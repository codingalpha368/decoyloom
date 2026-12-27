"""Crash recovery for one CEF stream. The decision journal never stores CEF bodies."""

import hashlib
import json
import re
from datetime import UTC, datetime

from .xsiam import DeliveryLedger


class CefLedger(DeliveryLedger):
    def __init__(self, path):
        super().__init__(path)
        with self.db:
            self.db.execute("""CREATE TABLE IF NOT EXISTS decisions(
                decided_at TEXT NOT NULL, record_id INTEGER NOT NULL,
                attempt TEXT NOT NULL UNIQUE, previous_status TEXT NOT NULL,
                decision TEXT NOT NULL)""")

            self.db.execute("""CREATE TABLE IF NOT EXISTS continuity(
                id INTEGER PRIMARY KEY CHECK(id=1), source TEXT, baseline INTEGER NOT NULL,
                high INTEGER NOT NULL, problem TEXT, detected_at TEXT, deleted INTEGER)""")

    def continuity(self):
        row = self.db.execute(
            "SELECT baseline,high,problem,detected_at,deleted FROM continuity WHERE id=1"
        ).fetchone()
        if row:
            return dict(zip(("baseline", "high", "problem", "detected_at", "deleted"), row))
        return None

    def check_page(self, page):
        """Check evidence continuity before any network submission, including idle polls."""
        saved = self.db.execute(
            "SELECT source,baseline,high,problem FROM continuity WHERE id=1"
        ).fetchone()
        history = page.get("continuity")
        cursor = self.cursor()
        source, baseline, high, _ = saved or (None, cursor, cursor, None)
        issue = None
        deleted = None
        if history is None:
            if source:
                issue = "history unavailable"
            elif not page["cursor_expired"]:
                return  # Pre-upgrade control with only the legacy cursor check.
            else:
                issue = "retention gap"
        else:
            current = history["source_id"]
            deleted = history["last_deleted"]
            latest = history["last_assigned"]
            if (
                not isinstance(current, str)
                or not re.fullmatch("[a-f0-9]{32}", current)
                or type(deleted) is not int
                or type(latest) is not int
                or not 0 <= deleted <= latest < 2**63
            ):
                raise ValueError("Invalid stream history")
            if source and source != current:
                issue = "source changed"
            elif latest < max(high, cursor):
                issue = "source rewound"
            else:
                if not source and not cursor and not self.head():
                    # A new zero-offset subscription starts with the retained prefix.
                    oldest = page.get("oldest_available_id")
                    baseline = oldest - 1 if oldest is not None else latest
                source = current
                high = latest
                if page["cursor_expired"] or deleted > max(baseline, cursor):
                    issue = "retention gap"
        if saved != (source, baseline, high, issue) or issue:
            with self.db:
                self.db.execute(
                    "INSERT INTO continuity VALUES(1,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET "
                    "source=excluded.source,baseline=excluded.baseline,high=excluded.high,"
                    "problem=excluded.problem,detected_at=CASE WHEN problem=excluded.problem "
                    "THEN detected_at ELSE excluded.detected_at END,deleted=excluded.deleted",
                    (
                        source,
                        baseline,
                        high,
                        issue,
                        datetime.now(UTC).isoformat() if issue else None,
                        deleted,
                    ),
                )
        if issue:
            raise RuntimeError("CEF stream stopped: " + issue)

    def head(self):
        row = self.db.execute(
            "SELECT alert_id,status,payload,created_at FROM deliveries "
            "WHERE alert_id>? ORDER BY alert_id LIMIT 1",
            (self.cursor(),),
        ).fetchone()
        if row is None:
            return None
        record, status, raw, created = row
        correlation = json.loads(raw)["correlation_id"]
        attempt = hashlib.sha256(json.dumps([record, created, correlation]).encode()).hexdigest()[
            :24
        ]
        return {
            "record_id": record,
            "status": status,
            "correlation_id": correlation,
            "created_at": created,
            "attempt": attempt,
        }

    def start(self, after):
        """Persist the initial offset, including zero, before any outbound request."""
        with self.db:
            self.db.execute("CREATE TABLE IF NOT EXISTS initialized (id INTEGER PRIMARY KEY)")
            if not self.db.execute("SELECT id FROM initialized WHERE id=1").fetchone():
                if not self.cursor():
                    if after is None:
                        raise ValueError("An initial cursor is required")
                    first = self.head()
                    if first and first["record_id"] <= after:
                        raise RuntimeError("Initial cursor would skip an outstanding delivery")
                    self.db.execute("UPDATE cursor SET value=? WHERE id=1", (after,))
                self.db.execute("INSERT INTO initialized VALUES(1)")

    def prepare(self, alert_id, payload):
        first = self.head()
        if first:
            if (
                first["record_id"] != alert_id
                or first["correlation_id"] != payload["correlation_id"]
            ):
                raise RuntimeError("Source record does not match pending delivery")
            if first["status"] in ("retry_ready", "connect_failed"):
                with self.db:
                    self.db.execute(
                        "UPDATE deliveries SET status='sending',created_at=?,response=NULL "
                        "WHERE alert_id=?",
                        (datetime.now(UTC).isoformat(), alert_id),
                    )
                return True
        return super().prepare(alert_id, payload)

    def advance(self, value):
        first = self.head()
        if value < self.cursor() or (
            first and (first["status"] != "accepted" or first["record_id"] != value)
        ):
            raise RuntimeError("Cannot skip a pending delivery")
        super().advance(value)

    def resolve(self, attempt, decision):
        """Called only while holding the same exclusive lock as the stopped worker."""
        with self.db:
            current = self.head()
            if not current or current["status"] not in ("sending", "needs_review"):
                raise ValueError("No ambiguous delivery at the cursor")
            if current["attempt"] != attempt or decision not in ("received", "retry"):
                raise ValueError("Review the current attempt before resolving")
            i = current["record_id"]
            self.db.execute(
                "INSERT INTO decisions VALUES(?,?,?,?,?)",
                (datetime.now(UTC).isoformat(), i, attempt, current["status"], decision),
            )
            self.db.execute(
                "UPDATE deliveries SET status=? WHERE alert_id=?",
                ("accepted" if decision == "received" else "retry_ready", i),
            )
            if decision == "received":
                self.db.execute("UPDATE cursor SET value=? WHERE id=1", (i,))

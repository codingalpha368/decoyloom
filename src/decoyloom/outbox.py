import asyncio
import hashlib
import json
import secrets
import sqlite3
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

import httpx

from .delivery import OUTBOX_LIMIT, REPORT_SECONDS
from .security import redact
from .telemetry import SESSION_IDLE_SECONDS, extract_markers


def observed_now():
    return datetime.now(UTC).isoformat()


class Outbox:
    """Durable bounded spool; the sensor has only the ingestion credential."""

    def __init__(self, settings):
        self.settings = settings
        Path(settings.spool_path).parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.db = sqlite3.connect(settings.spool_path, check_same_thread=False)
        self.db.executescript("""
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS pending(id INTEGER PRIMARY KEY, payload TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS canaries(digest TEXT PRIMARY KEY, source TEXT,
          request_id TEXT, expires REAL, canary_type TEXT, canary_scope TEXT,
          issued_surface TEXT, issued_action TEXT, fingerprint TEXT);
        CREATE TABLE IF NOT EXISTS counters(name TEXT PRIMARY KEY, value INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS markers(
          session_key TEXT PRIMARY KEY, marker TEXT NOT NULL, source TEXT,
          fingerprint TEXT, expires REAL);
        CREATE INDEX IF NOT EXISTS marker_expiry ON markers(expires);
        CREATE INDEX IF NOT EXISTS marker_lookup ON markers(marker);
        CREATE TABLE IF NOT EXISTS dead(
          id INTEGER PRIMARY KEY, payload TEXT NOT NULL, reason TEXT NOT NULL, created REAL);
        INSERT OR IGNORE INTO counters(name, value) VALUES('sequence', 0),('overflow',0);
        """)
        columns = {row[1] for row in self.db.execute("PRAGMA table_info(markers)")}
        for column in ("focus", "previous_focus"):
            if column not in columns:
                self.db.execute(f"ALTER TABLE markers ADD COLUMN {column} TEXT")
        self._migrate_canaries()
        self.last_error = None
        self.next_report = 0.0
        self._reuse_seen = set()

    def _migrate_canaries(self):
        columns = {row[1] for row in self.db.execute("PRAGMA table_info(canaries)")}
        for name, decl in (
            ("canary_type", "TEXT"),
            ("canary_scope", "TEXT"),
            ("issued_surface", "TEXT"),
            ("issued_action", "TEXT"),
            ("fingerprint", "TEXT"),
        ):
            if name not in columns:
                self.db.execute(f"ALTER TABLE canaries ADD COLUMN {name} {decl}")

    def _next_sequence(self):
        current = self.db.execute("SELECT value FROM counters WHERE name='sequence'").fetchone()[0]
        nxt = int(current) + 1
        self.db.execute("UPDATE counters SET value=? WHERE name='sequence'", (nxt,))
        return nxt

    def emit(self, peer, kind, data):
        event = {
            "sensor_id": self.settings.sensor_id,
            "source_ip": peer["source_ip"],
            "source_port": int(peer.get("source_port") or 0),
            "event_uid": secrets.token_hex(16),
            "request_id": peer["request_id"],
            "kind": kind,
            "observed_at": observed_now(),
            "data": redact(data),
        }
        with self.lock, self.db:
            if self.pending() >= OUTBOX_LIMIT:
                self.db.execute("UPDATE counters SET value=value+1 WHERE name='overflow'")
            else:
                event["sequence"] = self._next_sequence()
                self.db.execute("INSERT INTO pending(payload) VALUES(?)", (json.dumps(event),))
                return event
        raise RuntimeError("Sensor outbox full")

    def pending(self):
        with self.lock:
            return self.db.execute("SELECT count(*) FROM pending").fetchone()[0]

    def session_marker(self, peer, fingerprint):
        from .personas import active_persona

        key = f"{active_persona().marker_prefix}|{peer['source_ip']}|{fingerprint}"
        now = time.time()
        with self.lock, self.db:
            self.db.execute("DELETE FROM markers WHERE expires < ?", (now,))
            row = self.db.execute(
                "SELECT marker FROM markers WHERE session_key=? AND expires>?",
                (key, now),
            ).fetchone()
            if row:
                self.db.execute(
                    "UPDATE markers SET expires=? WHERE session_key=?",
                    (now + SESSION_IDLE_SECONDS, key),
                )
                return row[0]
            if self.db.execute("SELECT COUNT(*) FROM markers").fetchone()[0] >= 10000:
                self.db.execute(
                    "DELETE FROM markers WHERE rowid IN (SELECT rowid FROM markers ORDER BY expires LIMIT 1)"
                )
            marker = active_persona().marker_prefix + secrets.token_hex(12).upper()
            self.db.execute(
                "INSERT INTO markers(session_key,marker,source,fingerprint,expires) VALUES(?,?,?,?,?)",
                (key, marker, peer["source_ip"], fingerprint, now + SESSION_IDLE_SECONDS),
            )
            return marker

    def remember_preview(self, marker, name):
        from .decoy import current_related

        if name in current_related():
            with self.lock, self.db:
                self.db.execute(
                    "UPDATE markers SET previous_focus=focus, focus=? "
                    "WHERE marker=? AND expires>? AND focus IS NOT ?",
                    (name, marker, time.time(), name),
                )

    def recent_documents(self, marker):
        from .decoy import current_files, document_href

        with self.lock:
            row = self.db.execute(
                "SELECT focus,previous_focus FROM markers WHERE marker=? AND expires>?",
                (marker, time.time()),
            ).fetchone()
        catalog = current_files()
        return [
            {"id": name, "title": catalog[name]["title"], "href": document_href(name, marker)}
            for name in (row or ())
            if name in catalog
        ]

    def project_context(self, marker):
        from .decoy import current_files, current_related, document_href

        with self.lock:
            row = self.db.execute(
                "SELECT focus,previous_focus FROM markers WHERE marker=? AND expires>?",
                (marker, time.time()),
            ).fetchone()
        if not row:
            return []
        # Keep the previous preview available, after alternatives to immediate backtracking.
        targets = sorted(current_related().get(row[0], ()), key=lambda name: name == row[1])
        return [
            {
                "id": target,
                "title": current_files()[target]["title"],
                "href": document_href(target, marker),
            }
            for target in targets[:3]
        ]

    def follow_marker(self, peer, marker, fingerprint=""):
        marker = str(marker)[:32]
        now = time.time()
        with self.lock:
            row = self.db.execute(
                "SELECT source, fingerprint FROM markers WHERE marker=? AND expires>?",
                (marker, now),
            ).fetchone()
        if not row:
            return False
        self.emit(
            peer,
            "canary.followed",
            {
                "marker": marker,
                "issued_source": row[0],
                "issued_fingerprint": row[1],
                "cross_source": row[0] != peer["source_ip"],
                "fingerprint": fingerprint,
            },
        )
        return True

    def scan_request_for_markers(self, peer, blob, fingerprint=""):
        """Record a follow if a later request echoes a live document revision."""
        found = False
        for marker in extract_markers(blob):
            if self.follow_marker(peer, marker, fingerprint):
                found = True
        return found

    def scan_request_for_canaries(
        self, peer, blob, fingerprint="", surface="", action="", extra_digests=()
    ):
        """Record reuse when a later request presents a live synthetic credential."""
        from .canaries import canary_digest, extract_canary_tokens

        found = False
        tokens = extract_canary_tokens(blob)
        digests = [canary_digest(token) for token in tokens]
        for digest in extra_digests:
            if digest not in digests:
                digests.append(digest)
        for digest in digests[:8]:
            if self.use_digest(
                peer, digest, fingerprint, surface=surface, action=action, presented=True
            ):
                found = True
        return found

    def issue(
        self,
        peer,
        fingerprint="",
        canary_type="service_token",
        canary_scope="",
        surface="",
        action="",
    ):
        from .canaries import DEFAULT_SCOPES, TYPE_PREFIX_ATTR
        from .personas import active_persona

        persona = active_persona()
        prefix_attr = TYPE_PREFIX_ATTR.get(canary_type, "token_prefix")
        token = getattr(persona, prefix_attr) + secrets.token_urlsafe(24)
        digest = hashlib.sha256(token.encode()).hexdigest()
        scope = str(canary_scope or DEFAULT_SCOPES.get(canary_type, "project-export"))[:80]
        issued_surface = str(surface or "")[:16]
        issued_action = str(action or "")[:96]
        evicted = 0
        with self.lock, self.db:
            self.db.execute("DELETE FROM canaries WHERE expires < ?", (time.time(),))
            live = self.db.execute("SELECT count(*) FROM canaries").fetchone()[0]
            if live >= 10_000:
                overflow = live - 9_999
                self.db.execute(
                    "DELETE FROM canaries WHERE digest IN ("
                    "SELECT digest FROM canaries ORDER BY expires ASC LIMIT ?)",
                    (overflow,),
                )
                evicted = overflow
            self.db.execute(
                "INSERT INTO canaries(digest, source, request_id, expires, canary_type, "
                "canary_scope, issued_surface, issued_action, fingerprint) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (
                    digest,
                    peer["source_ip"],
                    peer["request_id"],
                    time.time() + 3600,
                    canary_type,
                    scope,
                    issued_surface,
                    issued_action,
                    str(fingerprint or "")[:32],
                ),
            )
        if evicted:
            try:
                self.emit(peer, "canary.capacity", {"evicted": evicted, "action": "evicted_oldest"})
            except RuntimeError:
                self.last_error = "canary_capacity"
        self.emit(
            peer,
            "canary.issued",
            {
                "canary_id": digest[:16],
                "canary_type": canary_type,
                "canary_scope": scope,
                "issued_surface": issued_surface,
                "issued_action": issued_action,
                "fingerprint": str(fingerprint or "")[:32],
            },
        )
        return token

    def lookup(self, token):
        digest = hashlib.sha256(str(token).encode()).hexdigest()
        return self.lookup_digest(digest)

    def lookup_digest(self, digest):
        with self.lock:
            row = self.db.execute(
                "SELECT source, request_id, canary_type, canary_scope, issued_surface, "
                "issued_action, fingerprint FROM canaries WHERE digest=? AND expires>?",
                (digest, time.time()),
            ).fetchone()
        if not row:
            return None
        return {
            "source": row[0],
            "request_id": row[1],
            "canary_type": row[2] or "service_token",
            "canary_scope": row[3] or "project-export",
            "issued_surface": row[4] or "",
            "issued_action": row[5] or "",
            "fingerprint": row[6] or "",
            "digest": digest,
        }

    def use(self, peer, token, fingerprint="", surface="", action=""):
        digest = hashlib.sha256(str(token).encode()).hexdigest()
        return self.use_digest(peer, digest, fingerprint, surface=surface, action=action)

    def use_digest(self, peer, digest, fingerprint="", surface="", action="", presented=False):
        row = self.lookup_digest(digest)
        if not row:
            return False
        key = (peer.get("request_id"), digest)
        with self.lock:
            if key in self._reuse_seen:
                return True
            self._reuse_seen.add(key)
            if len(self._reuse_seen) > 4096:
                self._reuse_seen = set(list(self._reuse_seen)[-2048:])
        reuse_surface = str(surface or "")[:16]
        reuse_action = str(action or "")[:96]
        issued_surface = row["issued_surface"]
        self.emit(
            peer,
            "canary.reused",
            {
                "canary_id": digest[:16],
                "canary_type": row["canary_type"],
                "canary_scope": row["canary_scope"],
                "issued_source": row["source"],
                "issued_request": row["request_id"],
                "issued_surface": issued_surface,
                "issued_action": row["issued_action"],
                "reuse_surface": reuse_surface,
                "reuse_action": reuse_action,
                "cross_source": row["source"] != peer["source_ip"],
                "cross_surface": bool(
                    issued_surface and reuse_surface and issued_surface != reuse_surface
                ),
                "presented": bool(presented),
                "fingerprint": str(fingerprint or "")[:32],
            },
        )
        return True

    def record_overflow(self):
        with self.lock, self.db:
            self.db.execute("UPDATE counters SET value=value+1 WHERE name='overflow'")

    def snapshot(self):
        with self.lock, self.db:
            self.db.execute(
                "DELETE FROM dead WHERE created < ?",
                (time.time() - self.settings.retention_days * 86400,),
            )
            counts = dict(self.db.execute("SELECT name,value FROM counters"))
            return {
                "report": "delivery.v1",
                "sensor_id": self.settings.sensor_id,
                "pending": self.pending(),
                "quarantined": self.db.execute("SELECT count(*) FROM dead").fetchone()[0],
                "overflow": counts["overflow"],
                "sequence": counts["sequence"],
                "failed": self.last_error == "collector_unavailable",
            }

    async def heartbeat(self, client):
        # Best effort only. Never queue a heartbeat or let it masquerade as an event.
        if time.monotonic() < self.next_report:
            return
        self.next_report = time.monotonic() + REPORT_SECONDS
        try:
            response = await client.post(
                self.settings.collector_url + "/ingest",
                headers={"Authorization": "Bearer " + self.settings.ingest_token},
                json=self.snapshot(),
            )
            response.raise_for_status()
        except (httpx.HTTPError, OSError):
            return

    def _permanent_rejection(self, status):
        return status in (400, 404, 413, 415, 422)

    async def deliver(self):
        # Reuse connections across batches and yield to visitor requests between them.
        async with httpx.AsyncClient(timeout=3, trust_env=False, follow_redirects=False) as client:
            while True:
                more = await self.flush(client)
                await self.heartbeat(client)
                await asyncio.sleep(0.05 if more else 1)

    async def flush(self, client=None):
        own = client is None
        if own:
            client = httpx.AsyncClient(timeout=3, trust_env=False, follow_redirects=False)
        try:
            with self.lock:
                rows = self.db.execute(
                    "SELECT id,payload FROM pending ORDER BY id LIMIT 100"
                ).fetchall()
            for row in rows:
                try:
                    response = await client.post(
                        self.settings.collector_url + "/ingest",
                        headers={"Authorization": "Bearer " + self.settings.ingest_token},
                        json=json.loads(row[1]),
                    )
                except (httpx.HTTPError, OSError):
                    self.last_error = "collector_unavailable"
                    return
                if self._permanent_rejection(response.status_code):
                    with self.lock, self.db:
                        self.db.execute(
                            "INSERT INTO dead(payload, reason, created) VALUES(?,?,?)",
                            (row[1], f"http_{response.status_code}", time.time()),
                        )
                        self.db.execute("DELETE FROM pending WHERE id=?", (row[0],))
                        self.db.execute(
                            "DELETE FROM dead WHERE id <= (SELECT max(id)-1000 FROM dead) OR created < ?",
                            (time.time() - self.settings.retention_days * 86400,),
                        )
                    self.last_error = f"rejected_{response.status_code}"
                    continue
                try:
                    response.raise_for_status()
                except httpx.HTTPError:
                    self.last_error = "collector_unavailable"
                    return
                with self.lock, self.db:
                    self.db.execute("DELETE FROM pending WHERE id=?", (row[0],))
            if not str(self.last_error).startswith("rejected_"):
                self.last_error = None
            return len(rows) == 100 and self.pending() > 0
        except (httpx.HTTPError, OSError, json.JSONDecodeError, ValueError):
            self.last_error = "collector_unavailable"
        finally:
            if own:
                try:
                    await self.heartbeat(client)
                finally:
                    await client.aclose()

    def close(self):
        with self.lock:
            self.db.close()

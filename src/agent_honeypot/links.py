"""Cross-session observations derived from retained, sensor-confirmed responses."""

import json
import re
from datetime import datetime, timedelta

from .decoy import current_related
from .personas import revision_pattern

SCHEMA = """
CREATE TABLE IF NOT EXISTS exposures(
  event_id INTEGER PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
  sensor TEXT NOT NULL, category TEXT NOT NULL, value_id TEXT NOT NULL,
  source TEXT NOT NULL, correlation TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS exposures_lookup ON exposures(
  sensor, category, value_id, source, correlation, event_id
);
CREATE TABLE IF NOT EXISTS evidence_links(
  origin INTEGER NOT NULL REFERENCES events(id) ON DELETE CASCADE,
  echo INTEGER PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
  category TEXT NOT NULL,
  origin_session TEXT NOT NULL, echo_session TEXT NOT NULL,
  echo_request TEXT NOT NULL, different_address INTEGER NOT NULL,
  UNIQUE(origin, echo_session, echo_request)
);
CREATE INDEX IF NOT EXISTS links_out ON evidence_links(origin_session,echo);
CREATE INDEX IF NOT EXISTS links_in ON evidence_links(echo_session,echo);
"""


def record(db, event_id, session_id, event, data, ip, fingerprint, observed):
    kind = event["kind"]
    sensor = event["sensor_id"]
    request = event["request_id"]
    if kind == "network.request" and data.get("status") == 200 and not data.get("rpc_error"):
        if revision_pattern().fullmatch(str(data.get("served_revision", ""))):
            values = ("revision", data["served_revision"], fingerprint)
        elif re.fullmatch(r"[a-f0-9]{16}", str(data.get("served_canary_id", ""))):
            values = ("credential", data["served_canary_id"], request)
        else:
            return
        category, value, correlation = values
        db.execute(
            "INSERT INTO exposures VALUES(?,?,?,?,?,?)",
            (event_id, sensor, category, value, ip, correlation),
        )
        return
    if kind == "canary.followed":
        category, value, correlation = (
            "revision",
            data.get("marker"),
            data.get("issued_fingerprint"),
        )
        lifetime = 1800
    elif kind == "canary.reused":
        category, value, correlation = (
            "credential",
            data.get("canary_id"),
            data.get("issued_request"),
        )
        lifetime = 3600
    else:
        return
    source = data.get("issued_source")
    if not all(isinstance(v, str) and v for v in (source, value, correlation)):
        return
    cutoff = (datetime.fromisoformat(observed) - timedelta(seconds=lifetime)).isoformat()
    # The most recent matching response is a witness, not necessarily causal.
    row = db.execute(
        "SELECT e.id,e.session_id FROM exposures x JOIN events e ON e.id=x.event_id "
        "WHERE x.sensor=? AND x.category=? AND x.value_id=? AND x.source=? AND x.correlation=? "
        "AND e.observed_at>? AND e.observed_at<? AND e.request_id<>? "
        "ORDER BY x.event_id DESC LIMIT 1",
        (sensor, category, value, source, correlation, cutoff, observed, request),
    ).fetchone()
    if (
        not row
        and category == "credential"
        and data.get("canary_type") == "webhook_secret"
        and re.fullmatch(r"[a-f0-9]{16}", value)
    ):
        # Older responses have no second fingerprint. Never infer one from issuance alone.
        matches = db.execute(
            "SELECT e.id,e.session_id,e.data FROM events e JOIN exposures x ON x.event_id=e.id "
            "WHERE e.sensor_id=? AND e.source_ip=? AND e.request_id=? AND x.category='credential' "
            "AND e.observed_at>? AND e.observed_at<? AND e.request_id<>? LIMIT 2",
            (sensor, source, correlation, cutoff, observed, request),
        ).fetchall()
        if len(matches) == 1 and json.loads(matches[0]["data"]).get("served_webhook_id") == value:
            row = matches[0]
    if row and row["session_id"] and row["session_id"] != session_id:
        db.execute(
            "INSERT OR IGNORE INTO evidence_links VALUES(?,?,?,?,?,?,?)",
            (
                row["id"],
                event_id,
                category,
                row["session_id"],
                session_id,
                request,
                int(source != ip),
            ),
        )


def describe(db, row):
    """Add a related preview only when both retained responses support the exact path."""
    result = dict(row)
    if row["category"] != "revision":
        return result
    matches = db.execute(
        "SELECT a.data AS original,b.data AS target,b.id FROM events a "
        "JOIN events echo ON echo.id=? JOIN events b ON b.sensor_id=echo.sensor_id "
        "AND b.source_ip=echo.source_ip AND b.request_id=echo.request_id "
        "AND b.session_id=echo.session_id AND b.kind='network.request' "
        "WHERE a.id=? AND b.observed_at>=a.observed_at LIMIT 2",
        (row["echo"], row["origin"]),
    ).fetchall()
    if len(matches) != 1:
        return result
    source, target = (json.loads(matches[0][key]) for key in ("original", "target"))
    served = source.get("file_served")
    opened = target.get("file_served")
    if not isinstance(served, dict) or not isinstance(opened, dict):
        return result
    name = served.get("name")
    dest = opened.get("name")
    related = source.get("related_documents")
    if (
        isinstance(name, str)
        and dest in current_related().get(name, ())
        and isinstance(related, list)
        and dest in related
        and served.get("mode") in ("mcp_preview", "rest_preview")
        and opened.get("mode") == "rest_preview"
        and target.get("status") == 200
        and target.get("http_method") == "GET"
        and target.get("path") == "/api/documents/" + dest
        and target.get("query") == "rev=" + source["served_revision"]
    ):
        result["related_preview"] = {"source": name, "target": dest, "event": matches[0]["id"]}
    return result


def page(db, session_id):
    rows = db.execute(
        "SELECT origin,echo,category,origin_session,echo_session,different_address "
        "FROM evidence_links WHERE origin_session=? OR echo_session=? ORDER BY echo DESC LIMIT 21",
        (session_id, session_id),
    ).fetchall()
    return {"items": [describe(db, row) for row in rows[:20]], "has_more": len(rows) > 20}


def observed_relays(requests, links):
    """Require the revision echo and credential response to share one sensor request."""
    results = []
    for first in links:
        if first["category"] != "revision":
            continue
        for second in links:
            if (
                second["category"] != "credential"
                or first["echo_session"] != second["origin_session"]
            ):
                continue
            sessions = [first["origin_session"], first["echo_session"], second["echo_session"]]
            if len(set(sessions)) != 3:
                continue
            middle = requests[first["echo"]]
            if middle[0] and middle == requests[second["origin"]]:
                results.append(
                    {
                        "sessions": sessions,
                        "events": [
                            first["origin"],
                            first["echo"],
                            second["origin"],
                            second["echo"],
                        ],
                        "basis": "revision_in_credential_request",
                        "coordination": "not_established",
                    }
                )
    return results


def campaign(db, root):
    """Bounded neighborhood of retained response/echo pairs, never an identity claim."""
    max_sessions, max_links, depth = 16, 32, 3
    sessions = {root: 0}
    queue = [root]
    edges = {}
    requests = {}
    truncated = False
    sensor = None
    for sid in queue:
        # Keep each direction independently indexed, even for a very busy session.
        candidates = []
        for field in ("origin_session", "echo_session"):
            rows = db.execute(
                "SELECT l.origin,l.echo,l.origin_session,l.echo_session,l.category,"
                "a.request_id,a.source_ip,b.request_id AS request_b,b.source_ip AS source_b,"
                "l.different_address,x.sensor,a.observed_at AS served_at,b.observed_at AS repeated_at "
                "FROM evidence_links l JOIN exposures x ON l.origin=x.event_id "
                "JOIN events a ON a.id=l.origin JOIN events b ON b.id=l.echo "
                f"WHERE l.{field}=? ORDER BY l.echo DESC LIMIT ?",
                (sid, max_links + 1),
            ).fetchall()
            truncated |= len(rows) > max_links
            candidates.extend(rows[:max_links])
        for row in sorted(candidates, key=lambda r: r["echo"], reverse=True):
            if row["echo"] in edges:
                continue
            if sensor is None:
                sensor = row["sensor"]
            other = row["origin_session"] if sid == row["echo_session"] else row["echo_session"]
            if (
                row["sensor"] != sensor
                or len(edges) >= max_links
                or (
                    other not in sessions
                    and (sessions[sid] >= depth or len(sessions) >= max_sessions)
                )
            ):
                truncated = True
                continue
            if other not in sessions:
                sessions[other] = sessions[sid] + 1
                queue.append(other)
            requests[row["origin"]] = (row["request_id"], row["source_ip"])
            requests[row["echo"]] = (row["request_b"], row["source_b"])
            edges[row["echo"]] = {
                k: row[k]
                for k in (
                    "origin",
                    "echo",
                    "origin_session",
                    "echo_session",
                    "category",
                    "different_address",
                    "served_at",
                    "repeated_at",
                )
            }
    ordered = sorted(edges.values(), key=lambda r: (r["repeated_at"], r["echo"]))
    return {
        "root": root,
        "sessions": [{"id": s, "distance": d} for s, d in sessions.items()],
        "links": ordered,
        "relays": observed_relays(requests, ordered),
        "truncated": truncated,
        "actor_identity": "not_established",
        "basis": "retained_response_echo_pairs",
    }

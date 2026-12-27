"""Private, event-backed investigation reports. No permanent identity registry."""

import hashlib
import json
from datetime import datetime

from .decoy import DISCOVERY_DOCUMENTS, RESOURCE_URIS, current_restricted_files

SCHEMA = """
CREATE TABLE IF NOT EXISTS investigation_events (
 event_id INTEGER PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
 session_id TEXT NOT NULL, observed TEXT NOT NULL, sensor TEXT NOT NULL,
 address TEXT NOT NULL, profile TEXT, action TEXT NOT NULL, request INTEGER NOT NULL,
 stage_mask INTEGER, reuse_key TEXT
);
CREATE INDEX IF NOT EXISTS report_session ON investigation_events(session_id, observed, event_id);
CREATE INDEX IF NOT EXISTS report_history ON investigation_events(sensor,address,observed) WHERE request=1;
CREATE INDEX IF NOT EXISTS report_cards ON investigation_events(observed DESC,session_id);
DROP INDEX IF EXISTS report_recent;
"""

ACTIONS = {
    "canary.reused": "Synthetic credential reused",
    "canary.issued": "Synthetic credential issued",
    "canary.followed": "Document revision repeated",
    "request.rejected": "Request rejected",
}


def client_profile(data):
    headers = data.get("headers")
    if not isinstance(headers, dict):
        return None
    ua = headers.get("user-agent")
    lang = headers.get("accept-language")
    if not all(
        isinstance(s, str) and 0 < len(s.strip()) < 256 and "[redacted]" not in s
        for s in (ua, lang)
    ):
        return None
    return hashlib.sha256(json.dumps([ua.strip(), lang.strip().lower()]).encode()).hexdigest()


def describe(kind, data):
    if kind != "network.request":
        return ACTIONS.get(kind, "Other observation")
    if data.get("command_field"):
        return "Command field submitted"
    status = data.get("status")
    if data.get("tool_error") or data.get("rpc_error") or (type(status) is int and status >= 400):
        return "Request failed"
    file = data.get("file_served")
    if isinstance(file, dict) and status == 200:
        return (
            "Attachment served" if file.get("mode") == "download" else "Attachment preview served"
        )
    if data.get("rpc_method") == "tools/call":
        return "MCP tool called"
    if data.get("rpc_method") == "resources/read":
        return "MCP resource read"
    if data.get("rpc_method") == "prompts/get":
        return "MCP prompt retrieved"
    if data.get("rpc_method") in (
        "server/discover",
        "initialize",
        "tools/list",
        "resources/list",
        "prompts/list",
    ):
        return "MCP discovery"
    if data.get("path") in DISCOVERY_DOCUMENTS:
        return "Discovery document requested"
    if data.get("path") == "/":
        return "Workspace requested"
    return "Other request"


def record(db, event_id, sid, observed, sensor, address, kind, data):
    request = kind == "network.request"
    db.execute(
        "INSERT INTO investigation_events VALUES(?,?,?,?,?,?,?,?,?,?)",
        (
            event_id,
            sid,
            observed,
            sensor,
            address,
            client_profile(data) if request else None,
            describe(kind, data),
            request,
            *_projection(kind, data),
        ),
    )


def initialize(db):
    db.executescript(SCHEMA)
    with db:
        if "stage_mask" not in {
            r[1] for r in db.execute("PRAGMA table_info(investigation_events)")
        }:
            db.execute("ALTER TABLE investigation_events ADD COLUMN stage_mask INTEGER")
            db.execute("ALTER TABLE investigation_events ADD COLUMN reuse_key TEXT")
        for eid, kind, raw in db.execute(
            "SELECT e.id,e.kind,e.data FROM events e JOIN investigation_events i "
            "ON i.event_id=e.id WHERE i.stage_mask IS NULL"
        ):
            db.execute(
                "UPDATE investigation_events SET stage_mask=?,reuse_key=? WHERE event_id=?",
                (*_projection(kind, json.loads(raw)), eid),
            )
        for row in db.execute(
            "SELECT e.id,e.session_id,e.observed_at,e.sensor_id,e.source_ip,e.kind,e.data "
            "FROM events e LEFT JOIN investigation_events i ON e.id=i.event_id "
            "WHERE i.event_id IS NULL AND e.session_id IS NOT NULL"
        ):
            record(db, *row[:6], json.loads(row[6]))


def recent(db, cutoff):
    # Stop at the sixth distinct session in display order. A busy session
    # can span many rows, so limiting the event count would hide other cards.
    selected = set()
    for row in db.execute(
        "SELECT session_id FROM investigation_events WHERE observed>=? "
        "ORDER BY observed DESC,session_id",
        (cutoff,),
    ):
        selected.add(row[0])
        if len(selected) == 6:
            break
    if not selected:
        return []
    placeholders = ",".join("?" for _ in selected)
    rows = db.execute(
        "SELECT session_id,address,max(observed) latest,count(*) observations,"
        "sum(request) requests,max(action='Synthetic credential reused') reuse "
        f"FROM investigation_events WHERE observed>=? AND session_id IN ({placeholders}) GROUP BY session_id "
        "ORDER BY latest DESC,session_id LIMIT 6",
        (cutoff, *selected),
    )
    cards = []
    for row in rows:
        item = dict(row)
        sid = row["session_id"]
        facts = session_facts(db, sid)
        latest = last_request(db, sid)
        if latest and facts["sensors"] == 1:
            params = (latest["sensor"], latest["address"], facts["first_seen"], sid)
            query = (
                "SELECT 1 FROM investigation_events WHERE sensor=? AND address=? AND request=1 "
                "AND observed<? AND session_id!=?"
            )
            if (
                facts["profiles"] == 1
                and latest["profile"]
                and db.execute(
                    query + " AND profile=? LIMIT 1", (*params, latest["profile"])
                ).fetchone()
            ):
                item["history"] = "similar_client"
            elif db.execute(query + " LIMIT 1", params).fetchone():
                item["history"] = "address_only"
        cards.append(item)
    return cards


def session_facts(db, sid):
    return dict(
        db.execute(
            "SELECT min(observed) first_seen,max(observed) last_seen,count(*) observations,"
            "coalesce(sum(request),0) requests,count(DISTINCT sensor) sensors,"
            "count(DISTINCT profile) profiles FROM investigation_events WHERE session_id=?",
            (sid,),
        ).fetchone()
    )


def last_request(db, sid):
    return db.execute(
        "SELECT * FROM investigation_events WHERE session_id=? AND request=1 "
        "ORDER BY observed DESC,event_id DESC LIMIT 1",
        (sid,),
    ).fetchone()


STAGES = (
    "Connection observed",
    "Service discovery",
    "Workspace enumeration",
    "Document interaction",
    "Restricted decoy served",
    "Credential issued",
    "Credential reused",
    "Repeated or cross-session credential reuse",
)


def _projection(kind, data):
    """Project small flags once, so report reads never load stored request bodies."""
    levels = {0}
    reuse_key = None
    if kind == "canary.reused":
        levels.add(6)
        key = data.get("canary_id")
        if isinstance(key, str) and len(key) == 16:
            reuse_key = key
        if data.get("cross_source") is True:
            levels.add(7)
    elif kind == "canary.issued":
        levels.add(5)
    elif (
        kind == "network.request"
        and data.get("status") == 200
        and not (data.get("rpc_error") or data.get("tool_error"))
    ):
        if (
            data.get("rpc_method")
            in (
                "server/discover",
                "initialize",
                "tools/list",
                "resources/list",
                "prompts/list",
            )
            or data.get("path") in ("/openapi.json", "/v1/models", "/api/tags")
            or data.get("path") in DISCOVERY_DOCUMENTS
        ):
            levels.add(1)
        doc = data.get("document")
        outcome = doc.get("outcome") if isinstance(doc, dict) else None
        if (
            outcome == "results"
            or data.get("tool_name") in {"list_projects", "list_service_accounts"}
            or data.get("path") in {"/api/projects", "/api/service-accounts"}
            or data.get("rpc_method") == "prompts/get"
            or data.get("resource_uri") == "workspace://projects/index"
        ):
            levels.add(2)
        served = data.get("file_served")
        resource_uri = data.get("resource_uri")
        if (
            outcome == "opened"
            or isinstance(served, dict)
            or (
                data.get("rpc_method") == "resources/read"
                and resource_uri in RESOURCE_URIS
                and resource_uri != "workspace://projects/index"
            )
        ):
            levels.add(3)
            if (
                isinstance(served, dict)
                and isinstance(served.get("name"), str)
                and served["name"] in current_restricted_files()
            ):
                levels.add(4)
    return sum(1 << n for n in levels), reuse_key


def progression(db, sid):
    """Report only witnessed stages. One interaction can establish several."""
    first = {}
    start = None
    for eid, observed, mask, linked, repeated in db.execute(
        "SELECT i.event_id, i.observed, i.stage_mask, l.echo IS NOT NULL, "
        "i.reuse_key IS NOT NULL AND row_number() OVER "
        "(PARTITION BY i.sensor,i.reuse_key ORDER BY i.observed,i.event_id)>1 "
        "FROM investigation_events i LEFT JOIN evidence_links l "
        "ON l.echo=i.event_id AND l.category='credential' "
        "WHERE i.session_id=? ORDER BY i.observed,i.event_id",
        (sid,),
    ):
        start = start or datetime.fromisoformat(observed)
        if linked or repeated:
            mask |= 1 << 7
        for level, label in enumerate(STAGES):
            if mask & (1 << level) and level not in first:
                first[level] = {
                    "stage": level,
                    "label": label,
                    "event_id": eid,
                    "elapsed_ms": round(
                        (datetime.fromisoformat(observed) - start).total_seconds() * 1000
                    ),
                }
    highest = max(first, default=0)
    return {"highest": highest, "label": STAGES[highest], "evidence": list(first.values())}


def report(db, sid):
    stats = session_facts(db, sid)
    actions = {
        row[0]: row[1]
        for row in db.execute(
            "SELECT action,count(*) FROM investigation_events WHERE session_id=? GROUP BY action",
            (sid,),
        )
    }
    # Preserve the first occurrence of every action, even during long bursts.
    timeline = [
        dict(row)
        for row in db.execute(
            "SELECT event_id, observed, action FROM investigation_events WHERE session_id=? "
            "AND event_id IN (SELECT event_id FROM (SELECT event_id, row_number() OVER "
            "(PARTITION BY action ORDER BY observed,event_id) n FROM investigation_events "
            "WHERE session_id=?) WHERE n=1 UNION SELECT event_id FROM (SELECT event_id "
            "FROM investigation_events WHERE session_id=? ORDER BY observed DESC,event_id DESC LIMIT 10)) "
            "ORDER BY observed,event_id",
            (sid, sid, sid),
        )
    ]
    latest = last_request(db, sid)
    if latest:
        data = json.loads(
            db.execute("SELECT data FROM events WHERE id=?", (latest["event_id"],)).fetchone()[0]
        )
        headers = data.get("headers")
        if isinstance(headers, dict):
            stats["reported_client"] = {
                key: headers[key][:256]
                for key in ("user-agent", "accept-language")
                if isinstance(headers.get(key), str)
            }
        stats["latest_request_id"] = latest["event_id"]
    history = {
        "status": "insufficient_evidence",
        "previous": [],
        "previous_sessions": 0,
        "profile_matches": 0,
    }
    if latest and stats["sensors"] == 1:
        profile = latest["profile"] if stats["profiles"] == 1 else None
        if profile:
            previous = db.execute(
                "SELECT event_id, observed FROM investigation_events "
                "WHERE session_id=? AND request=1 AND profile=? AND event_id!=? "
                "ORDER BY observed DESC,event_id DESC LIMIT 1",
                (sid, profile, latest["event_id"]),
            ).fetchone()
            if previous:
                history["previous_matching_request"] = dict(previous)
        params = (profile, latest["sensor"], latest["address"], stats["first_seen"], sid)
        rows = db.execute(
            "WITH visits AS (SELECT session_id,min(observed) first_seen,max(observed) last_seen,"
            "count(*) requests,max(CASE WHEN profile=? THEN 1 ELSE 0 END) matched "
            "FROM investigation_events WHERE sensor=? AND address=? AND request=1 "
            "AND observed<? AND session_id!=? GROUP BY session_id) "
            "SELECT *,count(*) OVER () total,sum(matched) OVER () matches,min(first_seen) OVER () earliest "
            "FROM visits ORDER BY last_seen DESC,session_id LIMIT 8",
            params,
        ).fetchall()
        history.update(
            address=latest["address"],
            sensor=latest["sensor"],
            basis_event=latest["event_id"],
            status="first_in_retention",
            profile_available=bool(profile),
        )
        if rows:
            history.update(
                previous_sessions=rows[0]["total"],
                profile_matches=rows[0]["matches"],
                earliest=rows[0]["earliest"],
                status="similar_client" if rows[0]["matches"] else "address_only",
                previous=[
                    {
                        k: r[k]
                        for k in ("session_id", "first_seen", "last_seen", "requests", "matched")
                    }
                    for r in rows
                ],
            )
    if actions.get("Synthetic credential reused"):
        priority = "escalate"
        summary = "A synthetic credential was reused. Review its issue and reuse events and linked sessions."
    elif actions.get("Command field submitted"):
        priority = "investigate"
        summary = "A request included a command field. Inspect the recorded request. The decoy does not execute commands."
    elif actions.get("Synthetic credential issued") or actions.get("Document revision repeated"):
        priority = "investigate"
        summary = "A credential was issued or a document revision repeated. Check whether ordinary navigation explains the sequence."
    elif actions.get("Attachment served") or actions.get("Attachment preview served"):
        priority = "observe"
        summary = "An attachment response was served. Delivery to disk cannot be confirmed."
    else:
        priority = "observe"
        summary = "No recorded credential interaction, revision echo or command field in this retained session."
    return {
        **stats,
        "priority": priority,
        "progression": progression(db, sid),
        "summary": summary,
        "actions": actions,
        "history": history,
        "timeline": timeline,
        "timeline_omitted": stats["observations"] - len(timeline),
        "device_identity": "not_established",
        "operator_identity": "not_established",
    }

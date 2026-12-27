"""Private incident summaries and optional, short-lived passive device context."""

import json
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

SNAPSHOT = Path("/run/observer/groups.json")


def summarize(db, sid, trigger, relay):
    sessions = relay["sessions"] if relay else [sid]
    rows = []
    partial = False
    for session in sessions:
        sample = db.execute(
            "SELECT event_id,session_id,observed,action FROM investigation_events "
            "WHERE session_id=? AND event_id<=? ORDER BY observed DESC,event_id DESC LIMIT 17",
            (session, trigger),
        ).fetchall()
        partial |= len(sample) > 16
        rows.extend(dict(r) for r in sample[:16])
    rows.sort(key=lambda r: (r["observed"], r["event_id"]))
    rules = [
        r[0]
        for r in db.execute(
            "SELECT DISTINCT rule FROM alerts WHERE event_id=? ORDER BY rule LIMIT 16", (trigger,)
        )
    ]
    actions = [
        "Check the exercise schedule and correlate these event IDs with approved test runs.",
        "Compare the timestamps with DHCP, authentication and endpoint logs before attribution.",
    ]
    if relay:
        actions.append(
            "Review the linked requests in order and check for similar activity on real services."
        )
    summary = "A high-severity rule triggered an investigation."
    if "canary_reused" in rules:
        summary = "A previously issued synthetic credential was used again."
    if relay:
        summary = "Three sessions connect a document preview, revision reuse and synthetic credential reuse."
    return {
        "summary": summary,
        "sessions": sessions,
        "timeline": rows,
        "partial": partial,
        "trigger_rules": rules,
        "recommended_actions": actions,
        "device_identity": "not_established",
    }


def snapshot():
    """Only the observer can publish a snapshot. Ignore stale or ambiguous input."""
    try:
        if not 0 <= time.time() - SNAPSHOT.stat().st_mtime <= 60:
            return None
        with SNAPSHOT.open("rb") as stream:
            raw = stream.read(512 * 1024 + 1)
        if len(raw) > 512 * 1024:
            return None
        data = json.loads(raw)
        index = {}
        for n, group in enumerate(data["groups"]):
            for eid, uid in group:
                if (
                    type(eid) is not int
                    or not isinstance(uid, str)
                    or eid in index
                    or len(index) >= 4096
                ):
                    return None
                index[eid] = (uid, n)
        if isinstance(data["sensor"], str):
            return data["sensor"], index
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        return None
    return None


def enrich(db, report, evidence):
    """Refresh on read so a late observer result can arrive and later expire."""
    incident = report.get("incident")
    if not incident:
        return report
    history = {"status": "insufficient_evidence", "previous": [], "window_hours": 24}
    incident["passive_history"] = history
    if not evidence:
        return report
    sensor, index = evidence
    cutoff = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    sessions = incident["sessions"]
    anchors = []
    for sid in sessions:
        rows = db.execute(
            "SELECT id,event_uid,observed_at FROM events WHERE session_id=? AND sensor_id=? "
            "AND id<=? AND kind='network.request' AND observed_at>=? ORDER BY id DESC LIMIT 16",
            (sid, sensor, report["event_id"], cutoff),
        )
        hits = [(index[r[0]][1], r[2]) for r in rows if r[0] in index and index[r[0]][0] == r[1]]
        if not hits:
            return report
        anchors.extend(hits)
    if len({g for g, _ in anchors}) != 1:
        history["status"] = "conflicting_observations"
        return report
    group = anchors[0][0]
    start = min(stamp for _, stamp in anchors)
    # A matched event ID alone is insufficient after a restore or a sensor change.
    pairs = [[eid, uid] for eid, (uid, n) in index.items() if n == group]
    prior = db.execute(
        "SELECT e.session_id, CASE WHEN i.action='MCP tool called' THEN "
        "CASE json_extract(e.data,'$.tool_name') "
        "WHEN 'export_project' THEN 'Project export requested' "
        "WHEN 'issue_export_credential' THEN 'Export credential requested' "
        "WHEN 'read_document' THEN 'Document requested' ELSE i.action END "
        "ELSE i.action END,e.id,e.observed_at FROM json_each(?) p "
        "CROSS JOIN events e ON e.id=json_extract(p.value,'$[0]') AND e.event_uid=json_extract(p.value,'$[1]') "
        "JOIN investigation_events i ON i.event_id=e.id "
        "WHERE e.sensor_id=? AND e.observed_at>=? AND e.observed_at<? AND i.request=1 "
        "AND e.session_id NOT IN (SELECT value FROM json_each(?)) "
        "ORDER BY e.observed_at DESC,e.id DESC LIMIT 101",
        (json.dumps(pairs), sensor, cutoff, start, json.dumps(sessions)),
    ).fetchall()
    visits = {}
    for sid, action, eid, observed in prior[:100]:
        visit = visits.setdefault(
            sid, {"session_id": sid, "last_observed": observed, "last_event_id": eid, "actions": []}
        )
        if action not in visit["actions"]:
            visit["actions"].append(action)
    history.update(
        status="prior_tag_match" if visits else "no_prior_match_in_sample",
        previous=list(visits.values())[:10],
        partial=len(prior) > 100 or len(visits) > 10,
    )
    return report

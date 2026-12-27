"""Read-only evidence projections shared by HTTP and management MCP."""

import json
from datetime import UTC, datetime

from fastapi import HTTPException

from . import delivery, incident, investigations, links
from .canaries import CANARY_TYPES
from .personas import PERSONAS
from .stix import session_attack_mapping

CATALOG = frozenset(doc["id"] for persona in PERSONAS.values() for doc in persona.documents)
TRUST = {
    "content_trust": "untrusted_network_observations",
    "ai_attribution": "not_established",
    "model_attribution": "not_established",
    "authorization": "not_established",
    "actor_identity": "not_established",
}


def graph(db, sid):
    group = links.campaign(db, sid)
    nodes = {
        "session:" + s["id"]: {"type": "session", "session_id": s["id"], "distance": s["distance"]}
        for s in group["sessions"]
    }
    edges = []
    for link in group["links"]:
        origin, echo = link["origin"], link["echo"]
        row = db.execute(
            "SELECT a.data,b.data FROM events a JOIN events b ON b.id=? WHERE a.id=?",
            (echo, origin),
        ).fetchone()
        data, repeated = map(json.loads, row)
        category = link["category"]
        key = f"{category}:{origin}"
        if category == "credential" and repeated.get("canary_type") in CANARY_TYPES:
            key += ":" + repeated["canary_type"]
        if key not in nodes:
            nodes[key] = {"type": category, "event_id": origin}
            edges.append(
                {
                    "source": "session:" + link["origin_session"],
                    "target": key,
                    "relation": "served",
                    "event_id": origin,
                    "observed_at": link["served_at"],
                }
            )
            doc = data.get("document")
            if category == "revision" and isinstance(doc, dict) and doc.get("outcome") == "opened":
                name = doc.get("id")
                if isinstance(name, str) and name in CATALOG:
                    doc_id = f"document:{origin}"
                    nodes[doc_id] = {"type": "document", "document_id": name}
                    edges.append(
                        {
                            "source": key,
                            "target": doc_id,
                            "relation": "preview_of",
                            "event_id": origin,
                            "observed_at": link["served_at"],
                        }
                    )
        edge = {
            "source": key,
            "target": "session:" + link["echo_session"],
            "relation": "repeated",
            "event_id": echo,
            "observed_at": link["repeated_at"],
            "different_address": bool(link["different_address"]),
        }
        if category == "credential" and repeated.get("canary_type") in CANARY_TYPES:
            edge["canary_type"] = repeated["canary_type"]
        edges.append(edge)
    return {
        "nodes": [{"id": key, **value} for key, value in nodes.items()],
        "edges": edges,
        "relays": group["relays"],
        "truncated": group["truncated"],
        "basis": group["basis"],
    }


def timeline(db, sid, after_event_id=0, limit=50):
    if not 1 <= limit <= 100 or not 0 <= after_event_id < 2**63:
        raise HTTPException(422, "Invalid timeline page")
    stamp = ""
    if after_event_id:
        anchor = db.execute(
            "SELECT observed FROM investigation_events WHERE session_id=? AND event_id=?",
            (sid, after_event_id),
        ).fetchone()
        if not anchor:
            raise HTTPException(410, "Timeline cursor unavailable for this session")
        stamp = anchor[0]
    rows = db.execute(
        "SELECT event_id, observed, action FROM investigation_events WHERE session_id=? "
        "AND (observed,event_id)>(?,?) ORDER BY observed,event_id LIMIT ?",
        (sid, stamp, after_event_id, limit + 1),
    ).fetchall()
    progression = investigations.progression(db, sid)
    items = []
    for row in rows[:limit]:
        items.append(
            {
                **dict(row),
                "first_stages": [
                    s["stage"] for s in progression["evidence"] if s["event_id"] == row["event_id"]
                ],
            }
        )
    return {
        "items": items,
        "progression": progression,
        "has_more": len(rows) > limit,
        "next_after_event_id": items[-1]["event_id"] if items else after_event_id,
    }


def facts(session):
    report = session["investigation"]
    return {
        "session_id": session["id"],
        "actions": report["actions"],
        "highest_stage": report["progression"]["highest"],
        "interaction_profile": report["interaction_profile"],
        "classification": session["features"]["classification"],
        "ttp_flags": session["ttp"]["flags"],
    }


def compare(first, second):
    left, right = facts(first), facts(second)
    actions = sorted(set(left["actions"]) | set(right["actions"]))
    return {
        "left": left,
        "right": right,
        "action_count_delta_right_minus_left": {
            action: right["actions"].get(action, 0) - left["actions"].get(action, 0)
            for action in actions
        },
        "common_ttp_flags": sorted(set(left["ttp_flags"]) & set(right["ttp_flags"])),
        "same_source_address": first["source_ip"] == second["source_ip"],
    }


def latest_report(db, sid):
    row = db.execute(
        "SELECT j.report FROM events e JOIN agent_jobs j ON e.id=j.event_id "
        "WHERE e.session_id=? AND j.report IS NOT NULL ORDER BY e.id DESC LIMIT 1",
        (sid,),
    ).fetchone()
    return incident.enrich(db, json.loads(row[0]), incident.snapshot()) if row else None


def project(store, view, sid=None, **params):
    with store.lock:
        db = store.db
        if view == "sensor-health":
            sensors = delivery.summary(db, datetime.now(UTC), store.settings.retention_days)
            return {
                **TRUST,
                "delivery": sensors,
                "retention_days": store.settings.retention_days,
                "max_events": store.settings.max_events,
                "retained_events": db.execute("SELECT count(*) FROM events").fetchone()[0],
                "receiver_delivery": "not_observed_by_control",
            }
        if not db.execute("SELECT 1 FROM sessions WHERE id=?", (sid,)).fetchone():
            raise HTTPException(404, "Session not found")
        base = {**TRUST, "session_id": sid}
        if view == "campaign-graph":
            return {**base, **graph(db, sid)}
        if view == "attack-timeline":
            return {**base, **timeline(db, sid, **params)}
        if view == "device-history":
            return {
                **base,
                "device_identity": "not_established",
                "history": investigations.report(db, sid)["history"],
            }
        session = store.get_session(sid)
        if view == "compare":
            other = store.get_session(params["other_session_id"])
            if not other:
                raise HTTPException(404, "Session not found")
            return {**base, **compare(session, other)}
        if view == "investigation-report":
            return {
                **base,
                **facts(session),
                "investigation": session["investigation"],
                "campaign": session["campaign"],
                "similar_workflows": session["similar_workflows"],
                "jev_advisory": store.latest_analysis(sid),
                "agent_report": latest_report(db, sid),
            }
        if view == "threat-intelligence":
            page = store.page("alerts", session_id=sid, limit=500)
            return {
                **base,
                "attack_mapping": session_attack_mapping(session, page["items"]),
                "observed_source": session["source_ip"],
                "alerts": [
                    {k: a[k] for k in ("id", "event_id", "severity", "rule")} for a in page["items"]
                ],
                "alerts_truncated": page["has_more"],
                "chains": session["canary_chains"],
            }
        raise HTTPException(404, "Unknown projection")

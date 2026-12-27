"""Private alert investigations and review-only synthetic exercise plans."""

import asyncio
import json
import logging
import sqlite3
from datetime import UTC, datetime, timedelta

from . import advisors, incident, links, workflows
from .personas import persona_from_settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS agent_jobs(
 event_id INTEGER PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
 provider TEXT NOT NULL, queued TEXT NOT NULL, started TEXT, report TEXT
);
CREATE INDEX IF NOT EXISTS agent_pending ON agent_jobs(event_id) WHERE report IS NULL;
CREATE TABLE IF NOT EXISTS agent_charges(started TEXT NOT NULL);
"""
EXERCISES = {
    "identity_review": ["access-review.json", "identity-review.json"],
    "cloud_ownership": ["service-inventory.json", "cloud-assets.json"],
    "release_review": ["cloud-assets.json", "release-pipeline.json"],
    "none": [],
}


def observe(db, event):
    """Only these booleans and counts can leave control for an optional advisor."""
    sid = event["session_id"]
    data = json.loads(event["data"])
    group = links.campaign(db, sid)
    relay = next((r for r in group["relays"] if r["events"][-1] == event["id"]), None)
    reused = event["kind"] == "canary.reused"
    actions = [
        r[0]
        for r in db.execute(
            "SELECT i.action FROM events e JOIN investigation_events i ON e.id=i.event_id "
            "WHERE e.session_id=? AND e.id<=? ORDER BY e.id DESC LIMIT 12",
            (sid, event["id"]),
        )
    ]
    facts = {
        "recent_attachment_count": sum(
            a in ("Attachment served", "Attachment preview served") for a in actions
        ),
        "recent_discovery_count": sum(
            a in ("MCP discovery", "Discovery document requested") for a in actions
        ),
        "recent_issuance_count": actions.count("Synthetic credential issued"),
        "credential_repeated": reused,
        "export_requested": reused
        and data.get("reuse_action") in ("POST /api/export", "export_project"),
        "cross_surface": reused and data.get("cross_surface") is True,
        "relay_observed": bool(relay),
        "linked_session_count": len(group["sessions"]) - 1,
        "partial_graph": group["truncated"],
    }
    return facts, relay, group


def local_decision(facts):
    return {
        "pivot": "linked_sessions" if facts["relay_observed"] else "session_history",
        "objective": "export_attempt" if facts["export_requested"] else "unclear",
        "exercise": "cloud_ownership" if facts["cross_surface"] else "identity_review",
    }


def investigate(db, event, group, pivot):
    sid = event["session_id"]
    if pivot == "linked_sessions":
        return {"links": group["links"], "partial": group["truncated"]}
    if pivot == "similar_workflows":
        comparison = workflows.compare(db, sid)
        # A newer reuse may already have replaced this one in the session.
        if comparison and event["id"] in comparison["events"]:
            return {
                "similarity_only": True,
                "matches": comparison["matches"],
                "partial": comparison["truncated"],
            }
        return {"similarity_only": True, "matches": []}
    rows = db.execute(
        "SELECT event_id,action FROM investigation_events WHERE session_id=? AND event_id<=? "
        "ORDER BY observed DESC,event_id DESC LIMIT 13",
        (sid, event["id"]),
    ).fetchall()
    return {"recent_actions": [dict(r) for r in reversed(rows[:12])], "partial": len(rows) > 12}


DRAFTS = {
    "identity_review": (
        "Role reconciliation",
        "The quarterly role comparison is pending owner sign-off.",
    ),
    "cloud_ownership": (
        "Archive ownership",
        "The archive and build runner share an operations owner.",
    ),
    "release_review": (
        "Release checkpoint",
        "The build passed verification and awaits release approval.",
    ),
}


def propose(exercise, persona):
    files = EXERCISES[exercise]
    draft = None
    if files:
        title, note = DRAFTS[exercise]
        draft = {
            "title": title,
            "body": f"{persona.org_name} / {persona.document_owner}\n{note}",
            "related": files,
        }
    return {
        "draft": draft,
        "exercise": exercise,
        "documents": files,
        "applied": False,
        "check": "Verify the second document appears in project references after previewing the first."
        if files
        else None,
    }


def reserve_call(db, now, budget):
    """Call inside the same write transaction as the job claim."""
    db.execute(
        "DELETE FROM agent_charges WHERE started<=?", ((now - timedelta(hours=1)).isoformat(),)
    )
    if db.execute("SELECT count(*) FROM agent_charges").fetchone()[0] >= budget:
        return False
    db.execute("INSERT INTO agent_charges VALUES(?)", (now.isoformat(),))
    return True


class Orchestrator:
    def __init__(self, store, transport=None):
        self.store = store
        self.settings = store.settings
        self.transport = transport
        self.lock = asyncio.Lock()

    async def run_one(self):
        if self.settings.agent_provider == "off":
            return False
        async with self.lock:
            return await self._process()

    async def _process(self):
        db = self.store.db
        now = datetime.now(UTC)
        stamp = now.isoformat()
        with self.store.lock, db:
            row = db.execute(
                "SELECT e.id,e.kind,e.session_id,e.data,j.provider,j.started FROM agent_jobs j "
                "JOIN events e ON e.id=j.event_id WHERE j.report IS NULL ORDER BY j.event_id LIMIT 1"
            ).fetchone()
            if not row:
                return False
            if row["started"] and row["started"] > (now - timedelta(seconds=60)).isoformat():
                return False
            claimed = db.execute(
                "UPDATE agent_jobs SET started=? WHERE event_id=? AND started IS ? AND report IS NULL",
                (stamp, row["id"], row["started"]),
            )
            if not claimed.rowcount:
                return False
            facts, relay, group = observe(db, row)
            provider = self.settings.agent_provider
            status = "local"
            if row["started"]:
                status = "interrupted"
            elif row["provider"] != provider:
                status = "provider_changed"
            elif provider != "local":
                status = (
                    "reserved"
                    if reserve_call(db, now, self.settings.agent_hourly_budget)
                    else "budget_exhausted"
                )

        choice = local_decision(facts)
        if status == "reserved":
            try:
                choice = await advisors.decide(self.settings, facts, self.transport)
                status = "complete"
            except advisors.PROVIDER_ERRORS:
                # A provider exception may contain an authorization header or response body.
                status = "provider_failed"
        with self.store.lock, db:
            if not db.execute("SELECT 1 FROM agent_jobs WHERE event_id=?", (row["id"],)).fetchone():
                return True
            report = {
                "session_id": row["session_id"],
                "event_id": row["id"],
                "completed_at": datetime.now(UTC).isoformat(),
                "status": status,
                "decision_source": provider if status == "complete" else "local",
                "model": self.settings.agent_model if status == "complete" else None,
                "observations": facts,
                "incident": incident.summarize(db, row["session_id"], row["id"], relay),
                "relay_event_ids": relay["events"] if relay else [],
                "pivot": choice["pivot"],
                "findings": investigate(db, row, group, choice["pivot"]),
                "objective_hypothesis": choice["objective"],
                "proposal": propose(choice["exercise"], persona_from_settings(self.settings)),
                "advisory": True,
                "actor_identity": "not_established",
                "coordination": "not_established",
                "ai_attribution": "not_established",
                "model_attribution": "not_established",
                "authorization": "not_established",
            }
            db.execute(
                "UPDATE agent_jobs SET report=? WHERE event_id=?", (json.dumps(report), row["id"])
            )
        return True

    async def serve(self):
        while True:
            try:
                worked = await self.run_one()
            except (sqlite3.Error, ValueError, KeyError, TypeError):
                logging.getLogger(__name__).error("Private investigation worker unavailable")
                worked = False
            await asyncio.sleep(0.25 if worked else 5)

    def reports(self, after_event_id=0, limit=20):
        if not 0 <= after_event_id < 2**63 or not 1 <= limit <= 50:
            raise ValueError("Invalid report page")
        with self.store.lock:
            rows = self.store.db.execute(
                "SELECT report FROM agent_jobs WHERE event_id>? AND report IS NOT NULL ORDER BY event_id LIMIT ?",
                (after_event_id, limit + 1),
            ).fetchall()
            pending = self.store.db.execute(
                "SELECT count(*) FROM agent_jobs WHERE report IS NULL"
            ).fetchone()[0]
            evidence = incident.snapshot() if rows else None
            items = [
                incident.enrich(self.store.db, json.loads(r[0]), evidence) for r in rows[:limit]
            ]
        return {
            "provider": self.settings.agent_provider,
            "items": items,
            "pending": pending,
            "next_after_event_id": items[-1]["event_id"] if items else after_event_id,
            "has_more": len(rows) > limit,
            "content_trust": "untrusted_network_observations",
        }

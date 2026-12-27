"""Periodic private coverage review. No sensor writes or visitor-controlled drafts."""

import asyncio
import json
import logging
import re
import sqlite3
from datetime import UTC, datetime, timedelta

from . import advisors, agents
from .personas import persona_from_settings
from .telemetry import SESSION_IDLE_SECONDS

SCHEMA = """
CREATE TABLE IF NOT EXISTS architecture_reviews(
 id INTEGER PRIMARY KEY AUTOINCREMENT, persona TEXT NOT NULL, started TEXT NOT NULL,
 report TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS architecture_recent ON architecture_reviews(persona,id);
"""
SAMPLE = 2000
KEEP = 24
ROUTES = {
    **{k: tuple(v) for k, v in agents.EXERCISES.items() if v},
    "assistant_governance": ("assistant-register.txt", "review-actions.csv"),
}
TOPICS = {
    "identity_review": (
        "Service identity reconciliation",
        "Role assignments are pending owner review.",
    ),
    "cloud_ownership": (
        "Archive ownership register",
        "The archive and build runner share one operations owner.",
    ),
    "release_review": (
        "Release approval record",
        "The build runner is scheduled for a release review.",
    ),
    "assistant_governance": (
        "Assistant governance record",
        "The assistant policy review is on the quarterly agenda.",
    ),
}
FORMATS = {"handover": "Operations handover", "minutes": "Review meeting minutes"}
PROMPT = (
    "Plan an isolated synthetic workspace test. Pick one eligible topic with a missing "
    "document transition and a suitable format. A source view followed by an offer but no "
    "destination preview is worth testing first. These are sample counts, not proof of failure. "
    "Return only the requested choices."
)


def coverage(db, persona, now):
    """Count ordered previews only within one sensor, session and revision context."""
    cutoff = (now - timedelta(days=1)).isoformat()
    rows = db.execute(
        "SELECT id,sensor_id,session_id,kind,data,observed_at FROM events WHERE "
        "coalesce(ingested_at,observed_at)>=? ORDER BY coalesce(ingested_at,observed_at) DESC,id DESC LIMIT ?",
        (cutoff, SAMPLE + 1),
    ).fetchall()
    counts = {topic: {"starts": 0, "offers": 0, "completions": 0} for topic in ROUTES}
    pending = {}
    for row in sorted(rows[:SAMPLE], key=lambda r: (r["observed_at"], r["id"])):
        if not row["session_id"] or row["kind"] != "network.request":
            continue
        data = json.loads(row["data"])
        marker = data.get("served_revision")
        file = data.get("file_served")
        if (
            data.get("status") != 200
            or data.get("rpc_error")
            or data.get("tool_error")
            or not isinstance(marker, str)
            or not re.fullmatch(re.escape(persona.marker_prefix) + r"[A-F0-9]{24}", marker)
            or not isinstance(file, dict)
            or file.get("mode") not in ("rest_preview", "mcp_preview")
        ):
            continue
        key = (row["sensor_id"], row["session_id"], marker)
        name = file.get("name")
        stamp = datetime.fromisoformat(row["observed_at"])
        previous = pending.pop(key, None)
        if previous:
            prior, issued = previous
            if (
                name == ROUTES[prior][1]
                and 0 < (stamp - issued).total_seconds() <= SESSION_IDLE_SECONDS
            ):
                counts[prior]["completions"] += 1
        for topic, (source, target) in ROUTES.items():
            if name != source:
                continue
            counts[topic]["starts"] += 1
            related = data.get("related_documents")
            if isinstance(related, list) and target in related:
                counts[topic]["offers"] += 1
                pending[key] = (topic, stamp)
    return {
        "sampled_events": min(len(rows), SAMPLE),
        "partial": len(rows) > SAMPLE,
        "since": cutoff,
        "routes": counts,
    }


def draft(persona, topic, format_name):
    source, target = ROUTES[topic]
    title, note = TOPICS[topic]
    owner = persona.document_owner
    source_title = persona.files[source]["title"]
    target_title = persona.files[target]["title"]
    if format_name == "handover":
        text = f"Shift owner — {owner}\n{note}\nThe open item is listed under {source_title}. The next shift has a copy of {target_title}."
    else:
        text = f"Chair — {owner}\nAgenda item — {source_title}\n{note}\nThe group agreed to include {target_title} in the next review pack."
    return {
        "topic": topic,
        "format": format_name,
        "applied": False,
        "requires_review": True,
        "document": {
            "id": f"{topic.replace('_', '-')}-{format_name}.txt",
            "title": f"{title} / {FORMATS[format_name]}",
            "body": f"{persona.org_name}\n{text}",
            "related": [source, target],
        },
        "validation": {
            "baseline": "Exercise the existing pair before considering the draft.",
            "preview": source,
            "expected_reference": target,
            "expected_events": ["attachment preview", "related document preview"],
            "draft_test": "In an isolated copy, preview the proposed document and verify both related titles against the catalog.",
            "control": "Repeat with a separate session. The two previews must not count as one transition.",
        },
    }


def candidates(snapshot, recent):
    gaps = [key for key, v in snapshot["routes"].items() if not v["completions"]]
    if not gaps:
        return []

    # Rotate through outstanding gaps before revisiting one with a different format.
    def priority(key):
        stats = snapshot["routes"][key]
        return (
            recent.index(key) if key in recent else len(recent),
            stats["offers"],
            stats["starts"],
        )

    return sorted(gaps, key=priority, reverse=True)


class Architect:
    def __init__(self, store, transport=None):
        self.store = store
        self.settings = store.settings
        self.transport = transport
        self.persona = persona_from_settings(self.settings)

    async def run_due(self, now=None):
        mode = self.settings.architect_mode
        if mode == "off":
            return False
        now = now or datetime.now(UTC)
        slug = self.persona.slug
        db = self.store.db
        due = (now - timedelta(hours=self.settings.architect_interval_hours)).isoformat()
        with self.store.lock, db:
            # Persist a usable local plan before any optional external request.
            last = db.execute(
                "SELECT started FROM architecture_reviews WHERE persona=? ORDER BY id DESC LIMIT 1",
                (slug,),
            ).fetchone()
            if last and last[0] > due:
                return False
            snapshot = coverage(db, self.persona, now)
            history = [
                json.loads(r[0])["proposal"]
                for r in db.execute(
                    "SELECT report FROM architecture_reviews WHERE persona=? ORDER BY id DESC LIMIT ?",
                    (slug, KEEP),
                )
            ]
            recent = [p["topic"] for p in history if p]
            gaps = candidates(snapshot, recent)
            report = {
                "coverage": snapshot,
                "proposal": None,
                "status": "covered",
                "decision_source": "local",
                "model": None,
            }
            if gaps:
                topic = gaps[0]
                previous = next((p["format"] for p in history if p and p["topic"] == topic), None)
                report.update(
                    status="local",
                    proposal=draft(
                        self.persona, topic, "minutes" if previous == "handover" else "handover"
                    ),
                )
            inserted = db.execute(
                "INSERT INTO architecture_reviews(persona,started,report) SELECT ?,?,? "
                "WHERE NOT EXISTS(SELECT 1 FROM architecture_reviews WHERE persona=? AND started>?)",
                (slug, now.isoformat(), json.dumps(report), slug, due),
            )
            if not inserted.rowcount:
                return False
            review_id = inserted.lastrowid
            db.execute(
                "DELETE FROM architecture_reviews WHERE persona=? AND id NOT IN "
                "(SELECT id FROM architecture_reviews WHERE persona=? ORDER BY id DESC LIMIT ?)",
                (slug, slug, KEEP),
            )
            if mode != "advisor" or not gaps:
                return True
            reserved = agents.reserve_call(db, now, self.settings.agent_hourly_budget)
            report["status"] = "local_reserved" if reserved else "budget_exhausted"
            db.execute(
                "UPDATE architecture_reviews SET report=? WHERE id=?",
                (json.dumps(report), review_id),
            )
        if not reserved:
            return True
        eligible = [key for key in gaps if key not in recent[: len(gaps) - 1]] or gaps
        try:
            choice = await advisors.request_choice(
                self.settings,
                {key: snapshot["routes"][key] for key in eligible},
                PROMPT,
                {"topic": eligible, "format": list(FORMATS)},
                self.transport,
            )
            report.update(
                status="complete",
                decision_source=self.settings.agent_provider,
                model=self.settings.agent_model,
                proposal=draft(self.persona, choice["topic"], choice["format"]),
            )
        except advisors.PROVIDER_ERRORS:
            report["status"] = "provider_failed"
        with self.store.lock, db:
            db.execute(
                "UPDATE architecture_reviews SET report=? WHERE id=?",
                (json.dumps(report), review_id),
            )
        return True

    async def serve(self):
        while True:
            try:
                await self.run_due()
            except (sqlite3.Error, ValueError, TypeError, KeyError):
                logging.getLogger(__name__).error("Private coverage review unavailable")
            await asyncio.sleep(60)

    def reports(self, limit=5):
        if not 1 <= limit <= KEEP:
            raise ValueError("Invalid review count")
        with self.store.lock:
            rows = self.store.db.execute(
                "SELECT id,started,report FROM architecture_reviews WHERE persona=? ORDER BY id DESC LIMIT ?",
                (self.persona.slug, limit),
            ).fetchall()
        return {
            "mode": self.settings.architect_mode,
            "persona": self.persona.slug,
            "interval_hours": self.settings.architect_interval_hours,
            "items": [
                {"id": r["id"], "started": r["started"], **json.loads(r["report"])} for r in rows
            ],
        }

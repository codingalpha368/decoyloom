"""Descriptive session comparisons. These never create evidence links."""

import json
import re

from .canaries import CANARY_TYPES
from .decoy import DISCOVERY_DOCUMENTS, PUBLIC_TOOLS

SCHEMA = """
CREATE INDEX IF NOT EXISTS reuse_recent ON events(id) WHERE kind='canary.reused';
CREATE INDEX IF NOT EXISTS reuse_session ON events(session_id,id) WHERE kind='canary.reused';
"""
ROUTES = frozenset(
    {
        *DISCOVERY_DOCUMENTS,
        "/openapi.json",
        "/api/projects",
        "/api/service-accounts",
        "/api/documents",
        "/api/integrations",
        "/api/audit-logs",
        "/api/service-token",
    }
)
CHANNELS = ("rest", "mcp", "model")


def _step(data):
    if data.get("status") != 200 or data.get("rpc_error") or data.get("tool_error"):
        return None
    path = data.get("path")
    if not isinstance(path, str):
        return None
    if path == "/mcp":
        method = data.get("rpc_method")
        if method == "tools/call" and data.get("tool_name") in PUBLIC_TOOLS:
            return data["tool_name"]
        if method in ("tools/list", "server/discover", "resources/list", "prompts/list"):
            return method
    if path in ROUTES:
        return path
    for route in ("/api/integrations/", "/api/documents/", "/api/files/"):
        if path.startswith(route):
            return route + "{id}"
    return None


def _signature(db, row):
    data = json.loads(row["data"])
    kind = data.get("canary_type")
    issued = data.get("issued_surface")
    reused = data.get("reuse_surface")
    cid = data.get("canary_id")
    if (
        kind not in CANARY_TYPES
        or issued not in CHANNELS
        or reused not in CHANNELS
        or not isinstance(cid, str)
        or not re.fullmatch("[a-f0-9]{16}", cid)
    ):
        return None
    # Inspect at most twelve preceding records. Exclude the reuse request itself.
    recent = db.execute(
        "SELECT id,kind,sensor_id,request_id,observed_at,data FROM events "
        "WHERE session_id=? AND id<? ORDER BY id DESC LIMIT 12",
        (row["session_id"], row["id"]),
    )
    steps = []
    ids = []
    before = row["observed_at"]
    for previous in recent:
        if previous["kind"] != "network.request" or previous["request_id"] == row["request_id"]:
            continue
        if previous["sensor_id"] != row["sensor_id"] or previous["observed_at"] > before:
            return None
        before = previous["observed_at"]
        step = _step(json.loads(previous["data"]))
        if not step or step in steps:
            return None
        steps.append(step)
        ids.append(previous["id"])
        if len(steps) == 3:
            return (kind, issued, reused, steps[::-1]), ids[::-1] + [row["id"]]
    return None


def compare(db, sid):
    return comparisons(db, sid)[0]


def comparisons(db, sid):
    row = db.execute(
        "SELECT * FROM events WHERE session_id=? AND kind='canary.reused' ORDER BY id DESC LIMIT 1",
        (sid,),
    ).fetchone()
    root = _signature(db, row) if row else None
    if not root:
        return None, None
    signature, events = root
    remote, local = [], []
    seen = {sid}
    candidates = db.execute(
        "SELECT * FROM events INDEXED BY reuse_recent WHERE kind='canary.reused' ORDER BY id DESC LIMIT 33"
    ).fetchall()
    for candidate in candidates[:32]:
        other = candidate["session_id"]
        if not other or other in seen:
            continue
        result = _signature(db, candidate)
        if result and result[0] == signature:
            seen.add(other)
            matches = local if candidate["sensor_id"] == row["sensor_id"] else remote
            matches.append({"session_id": other, "events": result[1]})

    def describe(matches):
        if not matches:
            return None
        return {
            "canary_type": signature[0],
            "issued_surface": signature[1],
            "reuse_surface": signature[2],
            "steps": signature[3],
            "events": events,
            "matches": matches[:5],
            "truncated": len(candidates) > 32 or len(matches) > 5,
            "actor_identity": "not_established",
            "alternative_explanations": ["shared_client_defaults", "independent_replay"],
        }

    return describe(remote), describe(local)

"""Multi-hop canary chain correlation from retained, redacted observations."""

from __future__ import annotations

import json

from .canaries import CANARY_TYPES, action_for, surface_for

SCHEMA = """
CREATE TABLE IF NOT EXISTS canary_hops(
  event_id INTEGER PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
  session_id TEXT NOT NULL,
  canary_id TEXT NOT NULL,
  canary_type TEXT NOT NULL,
  canary_scope TEXT NOT NULL,
  hop_kind TEXT NOT NULL,
  surface TEXT NOT NULL,
  action TEXT NOT NULL,
  source_ip TEXT NOT NULL,
  observed_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS canary_hops_session ON canary_hops(session_id, event_id);
CREATE INDEX IF NOT EXISTS canary_hops_canary ON canary_hops(canary_id, event_id);
CREATE INDEX IF NOT EXISTS canary_hops_source ON canary_hops(source_ip, canary_id);
"""

DISCOVERY_ACTIONS = frozenset(
    {
        "GET /llms.txt",
        "GET /.well-known/mcp.json",
        "GET /openapi.json",
        "GET /robots.txt",
        "GET /sitemap.xml",
        "tools/list",
        "initialize",
        "server/discover",
    }
)
ENUM_ACTIONS = frozenset(
    {
        "list_service_accounts",
        "GET /api/service-accounts",
        "list_projects",
        "GET /api/projects",
    }
)
HARVEST_ACTIONS = frozenset(
    {
        "get_integration_config",
        "search_audit_logs",
        "issue_export_credential",
        "GET /api/integrations",
        "POST /api/service-token",
    }
)


def _safe_type(value) -> str:
    text = str(value or "service_token")
    return text if text in CANARY_TYPES else "service_token"


def _safe_scope(value) -> str:
    text = str(value or "")[:80]
    return text or "project-export"


def _safe_canary_id(value) -> str | None:
    text = str(value or "")
    if len(text) == 16 and all(char in "0123456789abcdef" for char in text):
        return text
    return None


def record(db, event_id, session_id, event, data, ip, observed):
    kind = event["kind"]
    if kind not in {"canary.issued", "canary.reused", "network.request", "model.request"}:
        return
    canary_id = _safe_canary_id(data.get("canary_id") or data.get("served_canary_id"))
    hop_kind = None
    if kind == "canary.issued" and canary_id:
        hop_kind = "issued"
    elif kind == "canary.reused" and canary_id:
        hop_kind = "reused"
    elif kind in {"network.request", "model.request"} and canary_id:
        hop_kind = "referenced"
    if not hop_kind or not session_id:
        if kind == "network.request" and session_id:
            _record_activity(db, event_id, session_id, data, ip, observed)
        return
    if hop_kind == "issued":
        surface = str(data.get("issued_surface") or "")[:16]
        action = str(data.get("issued_action") or "")[:96]
    else:
        surface = str(data.get("reuse_surface") or "")[:16]
        action = str(data.get("reuse_action") or "")[:96]
    if surface not in {"rest", "mcp", "model"}:
        surface = surface_for(data.get("path"), data.get("tool_name"), kind)
    if not action:
        action = action_for(data.get("path"), data.get("tool_name"), data.get("http_method"))
    db.execute(
        "INSERT OR IGNORE INTO canary_hops VALUES(?,?,?,?,?,?,?,?,?,?)",
        (
            event_id,
            session_id,
            canary_id,
            _safe_type(data.get("canary_type")),
            _safe_scope(data.get("canary_scope")),
            hop_kind,
            surface,
            action or surface,
            ip,
            observed,
        ),
    )


def _record_activity(db, event_id, session_id, data, ip, observed):
    """Keep discovery and enumeration hops so named chains can be reconstructed."""
    action = action_for(data.get("path"), data.get("tool_name"), data.get("http_method"))
    rpc = str(data.get("rpc_method") or "")
    labels = {action, rpc, str(data.get("path") or ""), str(data.get("tool_name") or "")}
    interesting = bool(
        labels & DISCOVERY_ACTIONS
        or labels & ENUM_ACTIONS
        or labels & HARVEST_ACTIONS
        or str(data.get("path") or "").startswith("/api/integrations")
        or str(data.get("path") or "").startswith("/api/audit-logs")
        or data.get("tool_name") in {"get_integration_config", "search_audit_logs"}
    )
    if not interesting:
        return
    db.execute(
        "INSERT OR IGNORE INTO canary_hops VALUES(?,?,?,?,?,?,?,?,?,?)",
        (
            event_id,
            session_id,
            "",
            "activity",
            "observation",
            "activity",
            surface_for(data.get("path"), data.get("tool_name")),
            action or rpc or "activity",
            ip,
            observed,
        ),
    )


def _hops_for_session(db, session_id):
    rows = db.execute(
        "SELECT event_id, session_id, canary_id, canary_type, canary_scope, hop_kind, "
        "surface, action, source_ip, observed_at FROM canary_hops "
        "WHERE session_id=? ORDER BY event_id LIMIT 200",
        (session_id,),
    ).fetchall()
    return [dict(row) for row in rows]


def _related_hops(db, canary_ids, session_id):
    if not canary_ids:
        return []
    placeholders = ",".join("?" for _ in canary_ids)
    rows = db.execute(
        "SELECT event_id, session_id, canary_id, canary_type, canary_scope, hop_kind, "
        f"surface, action, source_ip, observed_at FROM canary_hops "
        f"WHERE canary_id IN ({placeholders}) AND session_id<>? ORDER BY event_id LIMIT 200",
        (*canary_ids, session_id),
    ).fetchall()
    return [dict(row) for row in rows]


def _public_hop(hop):
    item = {
        "event_id": hop["event_id"],
        "session_id": hop["session_id"],
        "hop_kind": hop["hop_kind"],
        "surface": hop["surface"],
        "action": hop["action"],
        "observed_at": hop["observed_at"],
    }
    if hop.get("canary_id"):
        item["canary_id"] = hop["canary_id"]
        item["canary_type"] = hop["canary_type"]
        item["canary_scope"] = hop["canary_scope"]
    return item


def _actions(hops):
    return [str(hop.get("action") or "") for hop in hops]


def detect_patterns(hops, related=()):
    """Return named multi-hop patterns supported by retained hops."""
    combined = list(hops) + list(related)
    actions = _actions(combined)
    issued = [hop for hop in combined if hop["hop_kind"] == "issued"]
    reused = [hop for hop in combined if hop["hop_kind"] in {"reused", "referenced"}]
    patterns = []

    discovered = any(
        hop["hop_kind"] == "activity"
        and (
            hop["action"] in DISCOVERY_ACTIONS
            or "llms.txt" in hop["action"]
            or "mcp.json" in hop["action"]
            or hop["action"] in {"tools/list", "initialize", "server/discover"}
        )
        for hop in combined
    )
    enumerated = any(
        hop["action"] in ENUM_ACTIONS or "service-accounts" in hop["action"] for hop in combined
    )
    harvested = any(
        hop["hop_kind"] == "issued"
        and hop["canary_type"] in {"api_key", "webhook_secret", "service_account_token"}
        for hop in issued
    ) or any(
        hop["action"] in HARVEST_ACTIONS or "integrations" in hop["action"] for hop in combined
    )
    cross_surface = False
    issued_surfaces = {(hop["canary_id"], hop["surface"]) for hop in issued if hop.get("canary_id")}
    for hop in reused:
        if not hop.get("canary_id"):
            continue
        for canary_id, surface in issued_surfaces:
            if canary_id == hop["canary_id"] and surface != hop["surface"]:
                cross_surface = True
                break
    if discovered and enumerated and harvested and (cross_surface or reused):
        patterns.append("discovery -> service_account_enum -> integration_secret_harvest -> cross_surface_reuse")

    mcp_issued = any(hop["surface"] == "mcp" for hop in issued)
    model_leak = any(hop["surface"] == "model" for hop in reused)
    if mcp_issued and model_leak:
        patterns.append("mcp_canary_issued -> model_prompt_leak")

    rest_issued = any(hop["surface"] == "rest" for hop in issued)
    mcp_reuse = any(hop["surface"] == "mcp" for hop in reused)
    if rest_issued and mcp_reuse:
        patterns.append("rest_canary_issued -> mcp_tool_reuse")

    if cross_surface and "discovery -> service_account_enum -> integration_secret_harvest -> cross_surface_reuse" not in patterns:
        patterns.append("cross_surface_reuse")

    sessions = {hop["session_id"] for hop in combined if hop.get("canary_id")}
    if len(sessions) > 1 and reused:
        patterns.append("cross_session_reuse")

    # Keep a stable unique order.
    unique = []
    for pattern in patterns:
        if pattern not in unique:
            unique.append(pattern)
    return unique, {
        "discovered": discovered,
        "enumerated": enumerated,
        "harvested": harvested,
        "cross_surface": cross_surface,
        "actions": actions[:40],
    }


def session_chains(db, session_id):
    hops = _hops_for_session(db, session_id)
    canary_ids = sorted({hop["canary_id"] for hop in hops if hop.get("canary_id")})
    related = _related_hops(db, canary_ids, session_id)
    patterns, signals = detect_patterns(hops, related)
    types = sorted({hop["canary_type"] for hop in hops if hop.get("canary_id")})
    return {
        "session_id": session_id,
        "hops": [_public_hop(hop) for hop in hops],
        "related_hops": [_public_hop(hop) for hop in related],
        "patterns": patterns,
        "signals": {
            "discovered": signals["discovered"],
            "enumerated": signals["enumerated"],
            "harvested": signals["harvested"],
            "cross_surface": signals["cross_surface"],
        },
        "canary_ids": canary_ids,
        "canary_types": types,
        "cross_session": bool(related),
        "content_trust": "untrusted_network_observations",
        "authorization": "not_established",
        "ai_attribution": "not_established",
    }


def window_chains(db, cutoff, limit=20):
    rows = db.execute(
        "SELECT DISTINCT session_id FROM canary_hops WHERE observed_at>=? AND canary_id<>'' "
        "ORDER BY session_id LIMIT ?",
        (cutoff, limit),
    ).fetchall()
    items = []
    for row in rows:
        summary = session_chains(db, row["session_id"])
        if summary["patterns"] or summary["canary_ids"]:
            items.append(
                {
                    "session_id": summary["session_id"],
                    "patterns": summary["patterns"],
                    "canary_ids": summary["canary_ids"],
                    "canary_types": summary["canary_types"],
                    "cross_session": summary["cross_session"],
                    "hop_count": len(summary["hops"]),
                }
            )
    return items


def dumps_safe(value):
    return json.loads(json.dumps(value))

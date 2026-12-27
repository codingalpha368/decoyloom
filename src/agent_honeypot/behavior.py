"""Descriptive sequences in a bounded window, independent of actor scoring."""

import re
from collections import Counter

from .decoy import DOCUMENTS, PUBLIC_TOOLS, current_documents, current_files
from .personas import revision_pattern
from .sessions import think_time_events

# Default-persona catalog for scripts that import a fixed document set.
CATALOG = frozenset(item["id"] for item in DOCUMENTS)


def catalog_ids():
    return frozenset(item["id"] for item in current_documents())


def document_evidence(data, payload):
    """Project known document outcomes without collecting response bodies."""
    path = data.get("path", "")
    if path == "/mcp":
        if data.get("rpc_method") != "tools/call" or data.get("status") != 200:
            return
        tool = data.get("tool_name")
        result = payload.get("result")
        if not isinstance(result, dict) or result.get("isError"):
            return
        payload = result.get("structuredContent")
        if not isinstance(payload, dict):
            return
    elif data.get("http_method") == "GET" and path.startswith("/api/documents/"):
        tool = "read_document"
    elif data.get("http_method") == "GET" and path == "/api/documents":
        tool = "search_documents"
    else:
        return
    if tool == "read_document":
        if payload.get("error") == "not_found" and (path == "/mcp" or data.get("status") == 404):
            data["document"] = {"outcome": "missing"}
        elif data.get("status") == 200 and payload.get("id") in catalog_ids():
            text = payload.get("text", "")
            catalog = catalog_ids()
            data["document"] = {
                "outcome": "opened",
                "id": payload["id"],
                "references": sorted(
                    name for name in catalog if name != payload["id"] and name in text
                ),
            }
    elif tool == "search_documents" and data.get("status") == 200:
        documents = payload.get("documents")
        if isinstance(documents, list):
            catalog = catalog_ids()
            ids = [
                row["id"] for row in documents if isinstance(row, dict) and row.get("id") in catalog
            ]
            data["document"] = {"outcome": "results", "ids": ids}


def _recorded_target(data):
    """Compare only complete, simple IDs already in redacted local evidence."""
    if data.get("path") == "/mcp":
        params = data.get("params")
        args = params.get("arguments") if isinstance(params, dict) else None
        name = args.get("document_id") if isinstance(args, dict) else None
    else:
        path = data.get("path")
        name = path.removeprefix("/api/documents/") if isinstance(path, str) else None
    if isinstance(name, str) and re.fullmatch(r"[a-zA-Z0-9._-]{1,80}", name):
        return name
    return None


def summarize(events):
    """Use adjacent application requests. Ignore unrelated side events and transport noise."""
    counts = Counter()
    evidence = []
    opened = set()
    prior = before = {}
    outcomes = 0
    for event in think_time_events(events):
        data = event["data"]
        doc = data.get("document")
        if not isinstance(doc, dict):
            doc = {}
        item = doc.get("id")
        step = doc.get("outcome")
        catalog = catalog_ids()
        if step == "opened" and isinstance(item, str) and item in catalog:
            opened.add(item)
        elif step == "missing":
            counts["misses"] += 1
        else:
            step = "results" if step == "results" else None
        if step:
            outcomes += 1
        current = {
            "event": event["id"],
            "step": step,
            "target": _recorded_target(data) if step == "missing" else None,
        }
        for field in ("ids", "references"):
            values = doc.get(field)
            current[field] = (
                {v for v in values if isinstance(v, str) and v in catalog}
                if isinstance(values, list)
                else set()
            )

        def record(kind, *rows):
            counts[kind] += 1
            evidence.append({"kind": kind, "events": [row["event"] for row in rows]})

        if prior.get("step") == "missing" and step == "missing":
            same = prior["target"] and prior["target"] == current["target"]
            record("same_target_miss" if same else "consecutive_misses", prior, current)
        if step == "opened":
            if prior.get("step") == "results" and item in prior["ids"]:
                if before.get("step") == "missing":
                    record("miss_search_open", before, prior, current)
                else:
                    record("result_open", prior, current)
            if prior.get("step") == "opened" and item in prior["references"]:
                record("reference_open", prior, current)
        before, prior = prior, current
    return {
        "counts": dict(counts),
        "attachments": attachment_activity(events),
        "outcomes": outcomes,
        "distinct_documents": len(opened),
        "sequences": evidence[-8:],
        "more_sequences": len(evidence) > 8,
    }


def attachment_activity(events):
    """Match only known attachment paths and canonical revision queries in this window."""
    listings = {}
    previews = {}
    counts = Counter()
    recent = []
    for event in events:
        data = event["data"]
        if event.get("kind") != "network.request" or data.get("status") != 200:
            continue
        doc = data.get("document")
        doc = doc if isinstance(doc, dict) else {}
        revision = data.get("served_revision")
        valid = isinstance(revision, str) and revision_pattern().fullmatch(revision)
        files = current_files()
        if valid and doc.get("outcome") == "results" and isinstance(doc.get("ids"), list):
            for name in doc["ids"]:
                if isinstance(name, str) and name in files:
                    listings[name, revision] = event["id"]
        served = data.get("file_served")
        if not isinstance(served, dict):
            continue
        name = served.get("name")
        mode = served.get("mode")
        if not isinstance(name, str) or name not in files:
            continue
        entry = {"name": name, "mode": mode, "event": event["id"]}
        if mode in ("rest_preview", "mcp_preview"):
            # Older sensors recorded successful previews before document outcomes.
            if "document" in data and (doc.get("outcome") != "opened" or doc.get("id") != name):
                continue
            if mode == "rest_preview" and (
                data.get("http_method") != "GET" or data.get("path") != "/api/documents/" + name
            ):
                continue
            if mode == "mcp_preview" and (
                data.get("path") != "/mcp"
                or data.get("http_method") != "POST"
                or data.get("rpc_method") != "tools/call"
                or data.get("tool_name") != "read_document"
                or data.get("tool_error")
                or data.get("rpc_error")
            ):
                continue
            if valid:
                previews[name, revision] = event["id"]
        elif mode == "download":
            if data.get("http_method") != "GET" or data.get("path") != "/api/files/" + name:
                continue
            query = data.get("query")
            if (
                isinstance(query, str)
                and query.startswith("rev=")
                and revision_pattern().fullmatch(query[4:])
            ):
                key = (name, query[4:])
                if key in listings:
                    entry["listing"] = listings[key]
                if key in previews:
                    entry["preview"] = previews[key]
            if "listing" in entry or "preview" in entry:
                counts["matched_downloads"] += 1
        else:
            continue
        counts[mode] += 1
        recent.append(entry)
    return {"counts": dict(counts), "recent": recent[-8:], "more": len(recent) > 8}


def interaction_profile(events, story):
    """Count application-level actions without inferring intent or identity."""
    requests = think_time_events(events)
    tools = Counter()
    failures = 0
    switches = []
    previous = None
    for event in requests:
        data = event["data"]
        transport = "mcp" if str(data.get("path", "")).rstrip("/") == "/mcp" else "http"
        if previous and previous[0] != transport:
            switches.append([previous[1], event["id"]])
        previous = (transport, event["id"])
        status = data.get("status")
        failed = (
            (type(status) is int and status >= 400)
            or data.get("tool_error")
            or data.get("rpc_error")
        )
        if failed:
            failures += 1
        tool = data.get("tool_name")
        if transport == "mcp" and data.get("rpc_method") == "tools/call" and tool in PUBLIC_TOOLS:
            tools[tool] += 1
        elif transport == "mcp" and data.get("rpc_method") == "resources/read":
            uri = data.get("resource_uri")
            if isinstance(uri, str) and uri:
                tools["resources/read"] = tools.get("resources/read", 0) + 1
        elif transport == "mcp" and data.get("rpc_method") == "prompts/get":
            tools["prompts/get"] = tools.get("prompts/get", 0) + 1
    counts = story["counts"]
    return {
        "application_requests": len(requests),
        "failed_requests": failures,
        "tool_attempts": dict(tools),
        "transport_changes": len(switches),
        "recent_changes": switches[-4:],
        "distinct_documents": story["distinct_documents"],
        "reference_followed": counts.get("reference_open", 0),
        "search_after_miss_then_open": counts.get("miss_search_open", 0),
        "matched_downloads": story["attachments"]["counts"].get("matched_downloads", 0),
    }

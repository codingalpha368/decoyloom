"""Owner-side portable CEF log forwarder. Preview locally unless --send is explicit."""

import argparse
import asyncio
import hashlib
import ipaddress
import json
import os
import re
import sqlite3
import ssl
import sys
import time
from contextlib import ExitStack, asynccontextmanager, closing
from datetime import datetime
from pathlib import Path

import httpx
from console import CONTROL, HOME, incident_report

from agent_honeypot import collectors
from agent_honeypot.canaries import CANARY_TYPES, DEFAULT_SCOPES
from agent_honeypot.cef_ledger import CefLedger as DeliveryLedger
from agent_honeypot.decoy import DISCOVERY_DOCUMENTS, PROMPT_NAMES, RESOURCE_URIS
from agent_honeypot.personas import PERSONAS, revision_pattern
from agent_honeypot.sessions import matches_exercise
from agent_honeypot.ttp import TTP_FLAGS

# One owner may receive observations from several built-in workspace personas.
CATALOG = frozenset(doc["id"] for persona in PERSONAS.values() for doc in persona.documents)
FILES = frozenset(name for persona in PERSONAS.values() for name in persona.files)
REVISION = revision_pattern()

ENDPOINT = re.compile(
    r"https://api-[a-z0-9-]+\.xdr\.[a-z0-9.-]+\.paloaltonetworks\.com/logs/v1/event"
)
TOOLS = {
    "read_document",
    "list_projects",
    "search_documents",
    "issue_export_credential",
    "export_project",
    "list_service_accounts",
    "get_integration_config",
    "search_audit_logs",
}
METHODS = {
    "initialize",
    "server/discover",
    "tools/list",
    "tools/call",
    "resources/list",
    "resources/read",
    "prompts/list",
    "prompts/get",
    "ping",
    "notifications/initialized",
}


def action(value):
    if value in TOOLS | METHODS | {"canary.followed", "canary.issued", "canary.reused"}:
        return value
    for prefix in ("/api/documents/", "/api/files/", "/api/projects/", "/api/integrations/"):
        if value.startswith(prefix):
            return prefix + "{id}"
    if value in RESOURCE_URIS or value in PROMPT_NAMES:
        return value
    return (
        value
        if value
        in {
            "/",
            "/api/documents",
            "/api/projects",
            "/api/integrations",
            "/api/service-accounts",
            "/api/audit-logs",
            "/api/service-token",
            "/api/export",
            "/api/chat",
            "/v1/chat/completions",
            "/mcp",
            "/openapi.json",
            *DISCOVERY_DOCUMENTS,
        }
        else "other"
    )


def subset(source, fields):
    return {key: source[key] for key in fields.split() if key in source}


async def enrich(control, alert, database):
    async def read(path, **params):
        response = await control.get("/v1/" + path, params=params)
        response.raise_for_status()
        return response.json()

    async def related(tool, session_id, **params):
        if not re.fullmatch("[a-f0-9]{16}", session_id):
            raise ValueError("Invalid session")
        try:
            if tool == "get_session":
                return await read("sessions/" + session_id)
            return await read("events", session_id=session_id, **params)
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code == 404:
                raise ValueError("Expired") from exc
            raise

    sid = alert["session_id"]
    evidence = (await read(f"events/{alert['event_id']}"))["event"]
    if any(evidence[k] != alert[k] for k in ("sensor_id", "session_id", "source_ip")):
        raise ValueError("Mismatched evidence")
    session = (await related("get_session", sid))["session"]
    page = await related("session_activity", sid, after_id=max(0, evidence["id"] - 80), limit=100)
    items = page["items"]
    candidates = [
        e
        for e in items
        if e["kind"] == "network.request"
        and e.get("request_id")
        and all(
            e.get(key) == evidence.get(key)
            for key in ("sensor_id", "session_id", "source_ip", "request_id")
        )
    ]
    link = candidates[0] if len(candidates) == 1 else None
    request = link or evidence
    d = request["data"]
    c = session["features"]["classification"]
    inv = session["investigation"]
    report = await incident_report(database, page, session, related) if database.is_file() else None
    review = session.get("jev_review") or {}
    record = {
        "schema": "north_quay_alert_v1",
        "correlation_id": f"{alert['sensor_id']}:{evidence['event_uid']}:{alert['rule']}",
        **subset(alert, "sensor_id session_id source_ip observed_at rule severity event_id"),
        "alert_id": alert["id"],
        "behavior": subset(
            inv.get("interaction_profile", {}),
            "application_requests failed_requests transport_changes distinct_documents reference_followed search_after_miss_then_open matched_downloads window_truncated",
        ),
        "progression": subset(inv.get("progression", {}), "highest label window_truncated"),
        "event_kind": evidence["kind"],
        "canary": canary_metadata(evidence),
        "event_uid": evidence["event_uid"],
        "ingested_at": evidence.get("ingested_at"),
        "session_window_truncated": bool(session["features"].get("window_truncated")),
        "alert_priority": inv.get("priority"),
        "source_port": request.get("source_port") or d.get("source_port"),
        "request_matched": link is not None,
        "request": subset(d, "http_method status body_bytes conversation_basis"),
        "action": action(str(d.get("tool_name") or d.get("rpc_method") or d.get("path", ""))),
        "client_fingerprint": request.get("fingerprint"),
        "session": subset(session, "started_at last_seen_at request_count"),
        "classification": subset(c, "actor_type confidence signals escalation"),
        "timing": subset(
            c.get("features", {}),
            "median_interval_ms burst_ratio duration_ms mcp_session_id_count mcp_handshake_count mcp_stream_resume",
        ),
        "history": subset(inv.get("history", {}), "status previous_sessions profile_matches"),
        "jev_advisory": subset(review, "status model actor_hypothesis through_event"),
        "identity": "not_established",
        "content_trust": "untrusted",
        "local_link_observed": False,
    }
    headers = d.get("headers") or {}
    ua = str(headers.get("user-agent", ""))
    record["ua_family"] = next(
        (
            v
            for v in (
                "iphone",
                "android",
                "windows",
                "linux",
                "macintosh",
                "curl",
                "python",
                "lab-device",
            )
            if v in ua.lower()
        ),
        "unknown",
    )
    if ua:
        record["ua_sha256"] = hashlib.sha256(ua.encode()).hexdigest()
    client = c.get("mcp_client") or {}
    if client.get("name"):
        record["self_reported_client_sha256"] = hashlib.sha256(client["name"].encode()).hexdigest()
    record["exercise_pattern"] = matches_exercise(items)
    record["timeline_partial"] = bool(
        page.get("has_more") or len(items) > 30 or evidence["id"] > 80
    )
    record["timeline"] = [
        {
            "id": e["id"],
            "time": e["observed_at"],
            "session": sid,
            "action": action(
                str(
                    e["data"].get("tool_name")
                    or e["data"].get("rpc_method")
                    or e["data"].get("path")
                    or e["kind"]
                )
            ),
        }
        for e in items[-30:]
    ]
    if report and link and any(e["id"] == link["id"] for e in report["timeline"]):
        record["local_link_observed"] = True
        record["recent_link_sessions_capped_10"] = len(report["history"])
        record["linked_exercise_pattern"] = report["exercise"]
        record["linked_sessions"] = [r["session"] for r in report["reviews"]]
        record["timeline_partial"] = report["partial"] or len(report["timeline"]) > 30
        record["timeline"] = [
            {**subset(e, "time session id"), "action": action(e["action"])}
            for e in report["timeline"][-30:]
        ]
    campaign = session.get("campaign") or {}
    record["campaign"] = {}
    if campaign.get("links"):
        record["campaign"] = {
            "sessions": len(campaign["sessions"]),
            "links": len(campaign["links"]),
            "truncated": bool(campaign["truncated"]),
        }
        # Forward only a proof ending at this alert. Never attach adjacent sessions by address.
        for relay in campaign.get("relays", []):
            ids = relay.get("events")
            if (
                isinstance(ids, list)
                and len(ids) == 4
                and all(type(i) is int and 0 < i < 2**63 for i in ids)
                and ids[-1] == alert["event_id"]
                and evidence["kind"] == "canary.reused"
            ):
                record["campaign"]["relay_event_ids"] = ids
                record["campaign"]["coordination"] = "not_established"
                break
    record["ai_attribution"] = "not_established"
    record["exercise_label_conflict"] = (
        record["exercise_pattern"] and c.get("actor_type") == "llm_agent"
    )
    return record


def escape(value):
    return (
        str(value).replace("\\", "\\\\").replace("=", "\\=").replace("\r", " ").replace("\n", " ")
    )


def canary_metadata(event):
    """Use only known classifications and fingerprints, never raw actions or scopes."""
    if event["kind"] not in ("canary.issued", "canary.reused"):
        return {}
    data = event["data"]
    result = {}
    kind = data.get("canary_type")
    if kind in CANARY_TYPES:
        result["canary_type"] = kind
        if data.get("canary_scope") == DEFAULT_SCOPES[kind]:
            result["canary_scope"] = DEFAULT_SCOPES[kind]
    for field in ("issued_surface", "reuse_surface"):
        if data.get(field) in ("model", "mcp", "rest"):
            result[field] = data[field]
    for field in ("cross_source", "cross_surface", "presented"):
        if type(data.get(field)) is bool:
            result[field] = data[field]
    for field, size in (("canary_id", 16), ("issued_request", 32)):
        value = data.get(field)
        if isinstance(value, str) and re.fullmatch("[0-9a-f]{" + str(size) + "}", value):
            result[field] = value
    return result


def event_metadata(event):
    """Project only catalog names, fixed schema keys and bounded scalar measurements."""
    data = event["data"]
    result = {
        k: v
        for k, v in data.items()
        if k
        in {
            "status",
            "body_bytes",
            "response_bytes",
            "sensor_duration_ms",
            "cross_source",
            "command_field",
            "rpc_error",
            "tool_error",
            "etag_replayed",
        }
        and type(v) in (bool, int)
    }
    if type(event.get("sequence")) is int:
        result["sequence"] = event["sequence"]
    if data.get("sensor_http_version") in ("1.0", "1.1", "2", "3"):
        result["sensor_http_version"] = data["sensor_http_version"]
    info = data.get("mcp_initialize")
    if isinstance(info, dict):
        version = info.get("protocol_version")
        if isinstance(version, str) and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", version):
            result["mcp_protocol"] = version
        caps = info.get("capability_keys")
        if isinstance(caps, list):
            result["capabilities"] = [
                k for k in ("roots", "sampling", "elicitation", "tasks") if k in caps
            ]
    params = data.get("params")
    args = params.get("arguments") if isinstance(params, dict) else None
    if isinstance(args, dict) and data.get("rpc_method") == "tools/call":
        result["argument_types"] = {
            k: type(args[k]).__name__
            for k in (
                "document_id",
                "project_id",
                "integration_id",
                "include_credentials",
                "limit",
                "query",
                "cursor",
                "document_revision",
                "token",
            )
            if k in args
        }
    doc = data.get("document")
    if isinstance(doc, dict) and isinstance(doc.get("id"), str) and doc["id"] in CATALOG:
        result["document_id"] = doc["id"]
    file = data.get("file_served")
    if (
        isinstance(file, dict)
        and isinstance(file.get("name"), str)
        and file["name"] in FILES
        and file.get("mode") in ("rest_preview", "mcp_preview", "download")
    ):
        result["attachment"] = file["name"]
        result["delivery"] = file["mode"]
        offered = data.get("related_documents")
        if file["mode"] != "download" and isinstance(offered, list):
            targets = list(
                dict.fromkeys(
                    n
                    for persona in PERSONAS.values()
                    for n in persona.related.get(file["name"], ())
                    if n in offered
                )
            )
            if targets:
                result["related_documents"] = targets
    document = data.get("discovery_document")
    if isinstance(document, str) and ("/" + document.lstrip("/")) in DISCOVERY_DOCUMENTS:
        result["discovery_document"] = document
    elif data.get("path") in DISCOVERY_DOCUMENTS:
        result["discovery_document"] = DISCOVERY_DOCUMENTS[data["path"]]
    uri = data.get("resource_uri")
    if isinstance(uri, str) and uri in RESOURCE_URIS:
        result["resource_uri"] = uri
    prompt = data.get("prompt_name")
    if isinstance(prompt, str) and prompt in PROMPT_NAMES:
        result["prompt_name"] = prompt
    flags = data.get("ttp")
    if isinstance(flags, list):
        known = [flag for flag in TTP_FLAGS if flag in flags]
        if known:
            result["ttp"] = known
    marker = data.get("marker" if event["kind"] == "canary.followed" else "served_revision")
    if isinstance(marker, str) and REVISION.fullmatch(marker):
        result["revision_sha256"] = hashlib.sha256(marker.encode()).hexdigest()
    refs = data.get("project_references")
    if isinstance(refs, list):
        result["project_references"] = [n for n in refs[:3] if isinstance(n, str) and n in FILES]
    result.update(canary_metadata(event))
    return result


def event_cef(event, destination=None, port=8080, parent=None):
    """One bounded CEF record per redacted sensor observation."""
    data = event["data"]
    kind = event["kind"]
    if not re.fullmatch(r"[a-zA-Z0-9._-]{1,80}", kind):
        raise ValueError("Invalid event kind")
    source = event["sensor_id"]
    uid = event["event_uid"]
    severity = {"canary.reused": 8, "canary.issued": 5, "canary.followed": 5}.get(kind, 2)
    if isinstance(data.get("ttp"), list) and data.get("ttp"):
        severity = max(severity, 6)
    op = action(
        str(
            data.get("tool_name")
            or data.get("resource_uri")
            or data.get("prompt_name")
            or data.get("rpc_method")
            or data.get("path")
            or kind
        )
    )
    method = data.get("http_method")
    metadata = event_metadata(event)
    metadata["route"] = action(str(data.get("path", "")))
    metadata["rpc_method"] = action(str(data.get("rpc_method", "")))
    ua = (data.get("headers") or {}).get("user-agent")
    if ua:
        metadata["ua_sha256"] = hashlib.sha256(str(ua).encode()).hexdigest()
    fields = {
        "rt": int(datetime.fromisoformat(event["observed_at"]).timestamp() * 1000),
        "externalId": f"{source}:{uid}",
        "src": event["source_ip"],
        "spt": event.get("source_port"),
        "dst": destination,
        "dpt": port if destination else None,
        "proto": "TCP",
        "act": op,
        "deviceExternalId": source,
        "requestMethod": method
        if method in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")
        else None,
        "cn1Label": "AlertId" if parent else None,
        "cn1": parent[0] if parent else None,
        "cn2Label": "EventId",
        "cn2": event["id"],
        "cs1Label": "Session",
        "cs1": event["session_id"],
        "cs2Label": "ParentAlert" if parent else None,
        "cs2": parent[1] if parent else None,
        "cs3Label": "ClientFingerprint",
        "cs3": event.get("fingerprint"),
        "cs4Label": "RequestId",
        "cs4": event.get("request_id"),
        "cs6Label": "Attribution",
        "cs6": "not_established",
        "msg": json.dumps(metadata, separators=(",", ":")),
    }
    extension = " ".join(f"{k}={escape(v)}" for k, v in fields.items() if v is not None and v != "")
    return f"CEF:0|North Quay|Agent Honeypot|2.3.1|{kind}|{kind}|{severity}|{extension}"


def heartbeat(ledger, elapsed_ms=None):
    """Private polling and transport status. No visitor content."""
    now = int(time.time())
    if elapsed_ms is None and now - getattr(ledger, "last_poll", 0) < 5:
        return
    ledger.last_poll = now
    with ledger.db:
        # Keep the cursor and outstanding work, plus a bounded recent success history.
        if now - getattr(ledger, "last_cleanup", 0) >= 300:
            ledger.db.execute(
                "DELETE FROM deliveries WHERE status='accepted' AND alert_id<=?",
                (ledger.cursor() - 10000,),
            )
            ledger.last_cleanup = now
        ledger.db.execute(
            "CREATE TABLE IF NOT EXISTS http_status (id INTEGER PRIMARY KEY, poll INTEGER, ack INTEGER, latency_ms INTEGER)"
        )
        ledger.db.execute(
            "INSERT INTO http_status VALUES (1,?,?,?) ON CONFLICT(id) DO UPDATE SET "
            "poll=excluded.poll,ack=coalesce(excluded.ack,ack),latency_ms=coalesce(excluded.latency_ms,latency_ms)",
            (now, now if elapsed_ms is not None else None, elapsed_ms),
        )


BEFORE_SEND = (
    collectors.BeforeWrite,
    httpx.ConnectError,
    httpx.ConnectTimeout,
    httpx.PoolTimeout,
    ssl.SSLCertVerificationError,
)


async def deliver(collector, ledger, i, correlation, line):
    if collector is None:
        print(line)
        return
    if ledger.prepare(i, {"correlation_id": correlation}):
        try:
            started = time.monotonic()
            await collector.send(line)
        except BEFORE_SEND:
            ledger.finish(i, "connect_failed")
            heartbeat(ledger)
            raise
        except (OSError, httpx.HTTPError, ValueError, RuntimeError, AttributeError):
            ledger.finish(i, "needs_review")
            heartbeat(ledger)
            raise
        ledger.finish(i, "accepted")
        heartbeat(ledger, round((time.monotonic() - started) * 1000))


async def events_batch(
    control, collector, ledger, after, destination=None, port=8080, limit=50, parent=None
):
    response = await control.get("/v1/events", params={"after_id": after, "limit": limit})
    response.raise_for_status()
    page = response.json()
    if ledger:
        ledger.check_page(page)
    elif page["cursor_expired"]:
        raise RuntimeError("Event retention gap")
    for event in page["items"]:
        i = event["id"]
        line = event_cef(event, destination, port, parent)
        await deliver(collector, ledger, i, f"{event['sensor_id']}:{event['event_uid']}", line)
        if ledger:
            ledger.advance(i)
    if ledger and not page["items"]:
        heartbeat(ledger)
    return page.get("has_more", False)


def cef(record, destination=None, port=8080):
    """Emit one CEF line with stable, typed correlation fields."""

    rule = record["rule"]
    if not re.fullmatch(r"[a-zA-Z0-9._-]{1,80}", rule):
        raise ValueError("Invalid rule ID")
    severity = {"low": 2, "medium": 5, "high": 8, "critical": 10}[record["severity"]]
    name = "Synthetic credential reused" if rule == "canary_reused" else rule
    fields = {
        "rt": int(datetime.fromisoformat(record["observed_at"]).timestamp() * 1000),
        "externalId": record["correlation_id"],
        "src": record["source_ip"],
        "spt": record["source_port"],
        "dst": destination,
        "dpt": port if destination else None,
        "proto": "TCP",
        "act": record["action"],
        "deviceExternalId": record["sensor_id"],
        "cn1Label": "AlertId",
        "cn1": record["alert_id"],
        "cn2Label": "EventId",
        "cn2": record["event_id"],
        "cn3Label": "TimelineEvents",
        "cn3": len(record["timeline"]),
        "cs1Label": "Session",
        "cs1": record["session_id"],
        "cs2Label": "RelatedSessions",
        "cs2": ",".join(record.get("linked_sessions", [])),
        "cs3Label": "ClientFingerprint",
        "cs3": record["client_fingerprint"],
        "cs4Label": "ExercisePattern",
        "cs4": str(record["exercise_pattern"]).lower(),
        "cs5Label": "Timeline",
        "cs5": ",".join(f"{e['id']}:{e['action']}" for e in record["timeline"]),
        "cs6Label": "Attribution",
        "cs6": "not_established",
        "msg": json.dumps(
            {
                k: record[k]
                for k in (
                    "campaign",
                    "canary",
                    "classification",
                    "progression",
                    "behavior",
                    "timing",
                    "history",
                    "jev_advisory",
                    "timeline_partial",
                    "exercise_label_conflict",
                    "ua_family",
                    "request",
                )
            },
            separators=(",", ":"),
        ),
    }
    extension = " ".join(f"{k}={escape(v)}" for k, v in fields.items() if v is not None and v != "")
    return f"CEF:0|North Quay|Agent Honeypot|2.3.1|{rule}|{name}|{severity}|{extension}"


async def batch(control, collector, ledger, database, after, minimum, destination=None, port=8080):
    response = await control.get("/v1/alerts", params={"after_id": after, "limit": 50})
    response.raise_for_status()
    page = response.json()
    if ledger:
        ledger.check_page(page)
    elif page["cursor_expired"]:
        raise RuntimeError("Alert retention gap")
    for alert in page["items"]:
        i = alert["id"]
        if alert["severity"] in minimum:
            record = await enrich(control, alert, database)
            line = cef(record, destination, port)
            await deliver(collector, ledger, i, record["correlation_id"], line)
        if ledger:
            ledger.advance(i)
    if ledger and not page["items"]:
        heartbeat(ledger)
    return page.get("has_more", False)


@asynccontextmanager
async def open_collector(name, secrets):
    if name is not None:
        config = collectors.settings(secrets.parent, name)
        async with collectors.receiver(*config) as sink:
            yield sink, config[0]
        return
    url = (secrets / "collector_url").read_text().strip()
    keyfile = secrets / "collector_token"
    if not ENDPOINT.fullmatch(url) or keyfile.stat().st_mode & 0o077:
        raise ValueError("Invalid collector URL or permissions")
    key = keyfile.read_text().strip()
    if not key:
        raise ValueError("Empty token")
    async with httpx.AsyncClient(
        base_url=url.removesuffix("/logs/v1/event"),
        headers={"Authorization": "Basic " + key},
        trust_env=False,
        follow_redirects=False,
        timeout=10,
    ) as collector:
        yield collectors.Xsiam(collector), url


async def main():
    home = Path(os.environ.get("HONEYPOT_FORWARD_HOME", HOME))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receiver", help="Named HTTPS or TLS syslog receiver. Omit for XSIAM.")
    parser.add_argument("--send", action="store_true")
    parser.add_argument("--after", type=int, help="Initial alert cursor (exclusive)")
    parser.add_argument(
        "--events-after",
        type=int,
        help="Also send individual events and all alert levels, starting after this event ID",
    )
    parser.add_argument("--include-medium", action="store_true")
    parser.add_argument("--follow", action="store_true", help="Poll every second with --send")
    parser.add_argument(
        "--destination", type=ipaddress.IPv4Address, help="Single sensor deployment only"
    )
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    if args.receiver is not None and not collectors.NAME.fullmatch(args.receiver):
        parser.error("Use a lowercase receiver name with up to 32 characters")
    if not 1 <= args.port <= 65535:
        parser.error("Invalid port")
    if args.follow and not args.send:
        parser.error("--follow requires --send")
    if args.after is not None and args.after < 0:
        parser.error("Use a nonnegative alert cursor")
    levels = {"high", "critical"}
    if args.events_after is not None:
        if args.events_after < 0:
            parser.error("Use a nonnegative event cursor")
        levels.update(("low", "medium"))
    if args.include_medium:
        levels.add("medium")
    os.umask(0o077)
    secrets = home / "secrets"
    token = (secrets / "read_token").read_text().strip()
    async with httpx.AsyncClient(
        base_url=CONTROL, headers={"Authorization": "Bearer " + token}, trust_env=False
    ) as control:
        database = home / "extreme.db"
        if not args.send:
            if args.events_after is not None:
                await events_batch(
                    control, None, None, args.events_after, args.destination, args.port
                )
            return await batch(
                control, None, None, database, args.after or 0, levels, args.destination, args.port
            )
        async with open_collector(args.receiver, secrets) as (collector, url):
            folder = home if not args.receiver else home / "receivers" / args.receiver
            with ExitStack() as stack:
                ledger = stack.enter_context(closing(DeliveryLedger(folder / "http-alerts.db")))
                events = None
                if args.events_after is not None:
                    events = stack.enter_context(closing(DeliveryLedger(folder / "http-events.db")))
                for current, offset in ((ledger, args.after), (events, args.events_after)):
                    if current is not None:
                        if args.receiver or home != HOME:
                            collectors.bind_receiver(current, url)
                        current.start(offset)
                delay = 1
                while True:
                    try:
                        more = False
                        if events:
                            more = await events_batch(
                                control,
                                collector,
                                events,
                                events.cursor(),
                                args.destination,
                                args.port,
                            )
                        more |= await batch(
                            control,
                            collector,
                            ledger,
                            database,
                            ledger.cursor(),
                            levels,
                            args.destination,
                            args.port,
                        )
                    except BEFORE_SEND:
                        if not args.follow:
                            raise
                        print(
                            f"Connection unavailable before send. Retrying in {delay}s.",
                            file=sys.stderr,
                        )
                        await asyncio.sleep(delay)
                        delay = min(60, delay * 2)
                        continue
                    delay = 1
                    if not args.follow:
                        break
                    await asyncio.sleep(0 if more else 1)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except (OSError, ValueError, RuntimeError, httpx.HTTPError, sqlite3.Error):
        raise SystemExit(
            "Forwarding stopped. Check local configuration, retention and delivery ledger."
        ) from None

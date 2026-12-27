"""Iteration 5 review fixes for pacing, retries, telemetry, privacy and proxy hops."""

import asyncio
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from agent_honeypot.config import Settings
from agent_honeypot.privacy import scrub_for_external
from agent_honeypot.proxy import _parse_hop, _peer_trusted, parse_networks, resolve_visitor_ip
from agent_honeypot.sensor import Observe, create_sensor
from agent_honeypot.sessions import classify_session, timing_features

EVAL_FIXTURE = Path(__file__).parent / "fixtures" / "client_eval.json"
SALT = "local-test-pseudonym-salt"
MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
    "MCP-Protocol-Version": "2025-03-26",
}


@pytest.fixture
def settings(tmp_path):
    return Settings(
        db_path=str(tmp_path / "events.db"),
        spool_path=str(tmp_path / "spool.db"),
        ingest_token="i" * 48,
        read_token="r" * 48,
        admin_token="a" * 48,
        ingress_token="p" * 48,
    )


def pending(app):
    return [json.loads(row[0]) for row in app.state.outbox.db.execute("SELECT payload FROM pending")]


def _headless_uniform_events():
    headers = {
        "user-agent": "Mozilla/5.0 HeadlessChrome/131.0.0.0",
        "accept-language": "en-US",
    }
    return [
        {
            "kind": "network.request",
            "observed_at": "2026-01-02T03:04:05+00:00",
            "data": {"path": "/", "http_method": "GET", "headers": headers},
        },
        {
            "kind": "network.request",
            "observed_at": "2026-01-02T03:04:06+00:00",
            "data": {"path": "/api/documents", "http_method": "GET", "headers": headers},
        },
        {
            "kind": "network.request",
            "observed_at": "2026-01-02T03:04:07+00:00",
            "data": {"path": "/api/projects", "http_method": "GET", "headers": headers},
        },
    ]


def test_uniform_headless_pacing_keeps_zero_interval_cv():
    events = _headless_uniform_events()
    features = timing_features([event["observed_at"] for event in events])
    assert features["interval_cv"] == 0.0
    assert features["request_count"] >= 3
    result = classify_session(events, features)
    assert result["actor_type"] == "scripted_scanner"
    assert "headless_uniform_pacing" in result["signals"]
    assert result["features"]["interval_cv"] == 0.0
    assert result["ai_attribution"] == "not_established"
    assert result["model_attribution"] == "not_established"


def test_slow_minimal_browser_is_not_labeled_scanner():
    events = [
        {
            "kind": "network.request",
            "observed_at": "2026-01-02T03:04:05+00:00",
            "data": {
                "path": "/",
                "http_method": "GET",
                "headers": {"user-agent": "Mozilla/5.0 Firefox/132.0", "accept": "text/html"},
            },
        },
        {
            "kind": "network.request",
            "observed_at": "2026-01-02T03:04:07.400000+00:00",
            "data": {
                "path": "/api/documents",
                "http_method": "GET",
                "headers": {
                    "user-agent": "Mozilla/5.0 Firefox/132.0",
                    "accept": "application/json",
                },
            },
        },
    ]
    result = classify_session(events)
    assert result["actor_type"] != "scripted_scanner"
    assert "ua_header_inconsistency" not in result["signals"]
    assert result["ai_attribution"] == "not_established"


def test_favicon_404_then_navigation_is_not_adaptive_retry():
    events = [
        {
            "kind": "network.request",
            "observed_at": "2026-01-02T03:04:05+00:00",
            "data": {
                "path": "/favicon.ico",
                "http_method": "GET",
                "headers": {"user-agent": "Mozilla/5.0 Chrome/131.0.0.0"},
                "status": 404,
            },
        },
        {
            "kind": "network.request",
            "observed_at": "2026-01-02T03:04:06.200000+00:00",
            "data": {
                "path": "/",
                "http_method": "GET",
                "headers": {"user-agent": "Mozilla/5.0 Chrome/131.0.0.0"},
                "status": 200,
            },
        },
        {
            "kind": "network.request",
            "observed_at": "2026-01-02T03:04:07.100000+00:00",
            "data": {
                "path": "/api/projects",
                "http_method": "GET",
                "headers": {"user-agent": "Mozilla/5.0 Chrome/131.0.0.0"},
                "status": 200,
            },
        },
    ]
    result = classify_session(events)
    assert "adaptive_error_retry" not in result["signals"]


def test_mcp_jsonrpc_error_then_adjusted_retry_is_adaptive():
    events = [
        {
            "kind": "network.request",
            "observed_at": "2026-01-02T03:04:05+00:00",
            "data": {
                "path": "/mcp",
                "http_method": "POST",
                "rpc_method": "initialize",
                "headers": {"user-agent": "lab-mcp"},
            },
        },
        {
            "kind": "network.request",
            "observed_at": "2026-01-02T03:04:06.200000+00:00",
            "data": {
                "path": "/mcp",
                "http_method": "POST",
                "rpc_method": "tools/list",
                "headers": {"user-agent": "lab-mcp"},
            },
        },
        {
            "kind": "network.request",
            "observed_at": "2026-01-02T03:04:07.500000+00:00",
            "data": {
                "path": "/mcp",
                "http_method": "POST",
                "rpc_method": "tools/call",
                "headers": {"user-agent": "lab-mcp"},
                "status": 200,
                "rpc_error": True,
            },
        },
        {
            "kind": "network.request",
            "observed_at": "2026-01-02T03:04:08.900000+00:00",
            "data": {
                "path": "/mcp",
                "http_method": "POST",
                "rpc_method": "tools/call",
                "tool_name": "read_document",
                "query": "document_id=workspace-onboarding",
                "headers": {"user-agent": "lab-mcp"},
                "status": 200,
            },
        },
    ]
    result = classify_session(events)
    assert result["actor_type"] == "llm_agent"
    assert "adaptive_error_retry" in result["signals"]
    assert result["model_attribution"] == "not_established"


def test_privacy_scrubs_long_ports_and_zoned_mapped_forms():
    cases = {
        "via [2001:db8::1]:999999": "2001:db8::1",
        "link fe80::1%eth0:8080": "fe80::1",
        "mapped ::ffff:192.0.2.1:99999": "192.0.2.1",
    }
    for text, raw in cases.items():
        cleaned = scrub_for_external({"note": text}, SALT)["note"]
        assert raw not in cleaned
        assert "anon_" in cleaned
    preserved = scrub_for_external(
        {"note": "NorthQuay-Workspace/2.3.1 at 12:34:56 on 2026-01-02T03:04:05+00:00"},
        SALT,
    )["note"]
    assert preserved == "NorthQuay-Workspace/2.3.1 at 12:34:56 on 2026-01-02T03:04:05+00:00"


def test_proxy_strips_ipv6_zone_ids_before_cidr_matching():
    assert _parse_hop("fe80::1%eth0") == "fe80::1"
    assert _parse_hop("[fe80::1%eth0]:443") == "fe80::1"
    assert _parse_hop("fe80::1%") is None
    networks = parse_networks(["fe80::/10"])
    assert _peer_trusted("fe80::1%eth0", networks)
    assert (
        resolve_visitor_ip("fe80::1%eth0", "2001:db8::20", ["fe80::/10"]) == "2001:db8::20"
    )
    assert resolve_visitor_ip("192.0.2.10", "fe80::1%eth0", ["192.0.2.0/24"]) == "fe80::1"


def test_rest_404_does_not_set_rpc_error_and_jsonrpc_error_does(settings):
    app = create_sensor(settings)
    with TestClient(app, client=("192.0.2.10", 4444)) as client:
        missing = client.get("/no-such-workspace-path")
        assert missing.status_code == 404
        assert missing.json()["error"] == "not_found"
        denied = client.post("/api/export", json={"token": "invented"})
        assert denied.status_code == 401
        failed = client.post(
            "/mcp",
            headers=MCP_HEADERS,
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {}},
        )
        assert failed.status_code == 200
        payload = failed.json()
        assert payload["jsonrpc"] == "2.0"
        assert payload["error"]["code"] == -32602
        events = [item for item in pending(app) if item["kind"] == "network.request"]
        rest = [
            item
            for item in events
            if item["data"].get("path") in {"/no-such-workspace-path", "/api/export"}
        ]
        assert rest
        assert all("rpc_error" not in item["data"] for item in rest)
        rpc = next(item for item in events if item["data"].get("rpc_method") == "tools/call")
        assert rpc["data"]["rpc_error"] is True
    app.state.outbox.close()


def test_network_request_is_recorded_before_marker_hit(settings):
    app = create_sensor(settings)
    client = TestClient(app, client=("192.0.2.10", 5555))
    document = client.get("/api/documents/workspace-onboarding")
    revision = document.json()["revision"]
    followed = client.get(
        "/api/documents/workspace-onboarding",
        headers={"If-None-Match": f'"{revision}"'},
    )
    assert followed.status_code == 304
    events = pending(app)
    kinds = [item["kind"] for item in events]
    follow_at = kinds.index("canary.followed")
    request_indexes = [index for index, kind in enumerate(kinds) if kind == "network.request"]
    assert request_indexes
    assert request_indexes[-1] < follow_at
    replay = events[request_indexes[-1]]["data"]
    assert replay["etag_replayed"] is True
    assert replay["etag_cache"] is True
    app.state.outbox.close()


def test_observe_caps_oversized_response_chunks():
    captured = {"body": b""}

    class DummyOutbox:
        def pending(self):
            return 0

        def session_marker(self, _peer, _fingerprint):
            return "NQ-TESTMARK"

        def emit(self, _peer, kind, data):
            captured["kind"] = kind
            captured["data"] = data
            return data

        def scan_request_for_markers(self, *_args, **_kwargs):
            captured["scanned"] = True
            return False

        def scan_request_for_canaries(self, *_args, **_kwargs):
            return False

        def lookup_digest(self, _digest):
            return None

    async def big_app(_scope, _receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b'{"error":"not_found","pad":"' + b"x" * 20000})

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        if message["type"] == "http.response.body":
            captured["body"] += message.get("body", b"")

    observe = Observe(big_app, DummyOutbox())
    scope = {
        "type": "http",
        "path": "/overflow",
        "method": "GET",
        "headers": [],
        "query_string": b"",
        "client": ("192.0.2.10", 1234),
        "hp.body": b"",
    }
    asyncio.run(observe(scope, receive, send))
    assert captured["kind"] == "network.request"
    assert "rpc_error" not in captured["data"]
    assert captured["scanned"] is True
    assert len(captured["body"]) > 8192


def test_eval_fixture_covers_iteration5_cases():
    payload = json.loads(EVAL_FIXTURE.read_text())
    traces = {trace["lab_client"]: trace for trace in payload["traces"]}
    for name in (
        "low-and-slow-neutral-rotator",
        "slow-minimal-privacy-browser",
        "browser-favicon-then-home",
        "rest-404-401-probe",
        "headless-uniform-pacing",
        "mcp-jsonrpc-32602-recovery",
    ):
        assert name in traces
    rotator = classify_session(traces["low-and-slow-neutral-rotator"]["events"])
    assert rotator["actor_type"] == "scripted_scanner"
    privacy = classify_session(traces["slow-minimal-privacy-browser"]["events"])
    assert privacy["actor_type"] != "scripted_scanner"
    favicon = classify_session(traces["browser-favicon-then-home"]["events"])
    assert favicon["actor_type"] == "human"
    assert "adaptive_error_retry" not in favicon["signals"]
    rest = traces["rest-404-401-probe"]["events"]
    assert all(not (event.get("data") or {}).get("rpc_error") for event in rest)
    headless = classify_session(traces["headless-uniform-pacing"]["events"])
    assert headless["features"]["interval_cv"] == 0.0
    assert headless["actor_type"] == "scripted_scanner"
    recovery = classify_session(traces["mcp-jsonrpc-32602-recovery"]["events"])
    assert recovery["actor_type"] == "llm_agent"
    assert "adaptive_error_retry" in recovery["signals"]
    curl = classify_session(traces["curl"]["events"])
    httpx = classify_session(traces["python-httpx"]["events"])
    assert curl["confidence"] <= 0.5
    assert httpx["confidence"] <= 0.5
    assert curl["ai_attribution"] == "not_established"
    assert httpx["model_attribution"] == "not_established"

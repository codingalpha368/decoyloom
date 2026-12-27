"""Review fixes and expanded client-evaluation coverage for iteration 3."""

import json
from dataclasses import replace
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from mcp import Client

from agent_honeypot.config import Settings
from agent_honeypot.control import create_control
from agent_honeypot.ingress import create_ingress
from agent_honeypot.management import safe_session_id
from agent_honeypot.privacy import scrub_for_external
from agent_honeypot.proxy import resolve_visitor_ip
from agent_honeypot.sensor import create_sensor
from agent_honeypot.sessions import classify_session
from agent_honeypot.store import Store

EVAL_FIXTURE = Path(__file__).parent / "fixtures" / "client_eval.json"
SALT = "local-test-pseudonym-salt"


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


def test_scrub_text_pseudonymizes_ip_port_forms_without_mangling_versions():
    samples = {
        "peer 203.0.113.10:54321 seen": "203.0.113.10",
        "peer 198.51.100.20 seen": "198.51.100.20",
        "via [2001:db8::10]:443": "2001:db8::10",
        "via 2001:db8::10": "2001:db8::10",
    }
    for text, raw_ip in samples.items():
        cleaned = scrub_for_external({"note": text}, SALT)["note"]
        assert raw_ip not in cleaned
        assert "anon_" in cleaned
    preserved = scrub_for_external(
        {"note": "NorthQuay-Workspace/2.3.1 at 12:34:56 on 2026-01-02T03:04:05+00:00"},
        SALT,
    )["note"]
    assert "2.3.1" in preserved
    assert "12:34:56" in preserved
    assert "2026-01-02T03:04:05+00:00" in preserved
    ported = scrub_for_external({"note": "203.0.113.10:54321"}, SALT)["note"]
    assert ported.endswith(":54321")


def test_service_token_scans_document_revision_and_if_match(settings):
    app = create_sensor(settings)
    client = TestClient(app, client=("192.0.2.10", 2222))
    document = client.get("/api/documents/workspace-onboarding")
    assert document.status_code == 200
    assert document.headers["etag"].startswith('"NQ-')
    revision = document.json()["revision"]
    client.post(
        "/api/service-token",
        json={"document_revision": "not-the-marker"},
        headers={"If-Match": f'"{revision}"'},
    )
    events = pending(app)
    assert any(item["kind"] == "canary.followed" for item in events)
    app.state.outbox.close()


def test_document_get_sets_etag_on_200_and_304(settings):
    app = create_sensor(settings)
    client = TestClient(app)
    document = client.get("/api/documents/workspace-onboarding")
    assert document.status_code == 200
    assert document.headers["etag"] == f'"{document.json()["revision"]}"'
    cached = client.get(
        "/api/documents/workspace-onboarding",
        headers={"If-None-Match": document.headers["etag"]},
    )
    assert cached.status_code == 304
    assert cached.headers["etag"] == document.headers["etag"]
    app.state.outbox.close()


def test_workspace_error_shapes_for_method_validation_and_json(settings):
    sensor = create_sensor(settings)
    ingress = create_ingress(settings, transport=httpx.ASGITransport(app=sensor))
    with TestClient(ingress, client=("192.0.2.10", 4321)) as client:
        method = client.post("/api/projects")
        assert method.status_code == 405
        assert method.json()["error"] == "method_not_allowed"
        assert "detail" not in method.json()
        invalid = client.post("/api/export", json={})
        assert invalid.status_code == 422
        assert invalid.json() == {
            "error": "invalid_request",
            "message": "The request body or parameters are invalid.",
        }
        malformed = client.post(
            "/api/export",
            content=b"{",
            headers={"content-type": "application/json"},
        )
        assert malformed.status_code == 422
        assert malformed.json()["error"] == "invalid_request"
        assert "detail" not in malformed.json()
    sensor.state.outbox.close()


def test_safe_session_id_rejects_path_and_query_injection():
    assert safe_session_id("abc123_ID-9") == "abc123_ID-9"
    for value in ("../stats", "abc?x=1", "a/b", "id with space", "", "x" * 65):
        with pytest.raises(ValueError, match="Invalid session id"):
            safe_session_id(value)


async def test_management_get_session_rejects_crafted_ids(settings):
    app = create_control(settings)
    async with Client(app.state.mcp) as client:
        response = await client.call_tool("get_session", {"session_id": "../v1/stats"})
        assert response.is_error
    app.state.store.close()


def test_untrusted_forwarded_for_cannot_spoof_source(settings):
    calls = []

    async def upstream(request):
        calls.append(request)
        return httpx.Response(200, json={"ok": True})

    app = create_ingress(settings, transport=httpx.MockTransport(upstream))
    with TestClient(app, client=("192.0.2.10", 4321)) as client:
        response = client.get(
            "/api/projects",
            headers={
                "X-Forwarded-For": "198.51.100.20",
                "X-Honeypot-Peer": "203.0.113.9",
                "X-Honeypot-Ingress": "forged",
            },
        )
        assert response.status_code == 200
    assert calls[0].headers["x-honeypot-peer"] == "192.0.2.10"
    assert calls[0].headers["x-honeypot-ingress"] == settings.ingress_token


def test_trusted_proxy_uses_right_to_left_forwarded_for(settings):
    settings = replace(settings, trusted_proxy_cidrs=["192.0.2.0/24"])
    calls = []

    async def upstream(request):
        calls.append(request)
        return httpx.Response(200, json={"ok": True})

    app = create_ingress(settings, transport=httpx.MockTransport(upstream))
    with TestClient(app, client=("192.0.2.10", 4321)) as client:
        assert (
            client.get(
                "/api/projects",
                headers={"X-Forwarded-For": "198.51.100.20, 192.0.2.8"},
            ).status_code
            == 200
        )
        assert (
            client.get(
                "/api/projects",
                headers={"X-Forwarded-For": "not-an-ip"},
            ).status_code
            == 200
        )
    assert calls[0].headers["x-honeypot-peer"] == "198.51.100.20"
    assert calls[1].headers["x-honeypot-peer"] == "192.0.2.10"


def test_resolve_visitor_ip_fail_closed_cases():
    assert resolve_visitor_ip("192.0.2.10", "198.51.100.20", []) == "192.0.2.10"
    assert (
        resolve_visitor_ip("203.0.113.5", "198.51.100.20", ["192.0.2.0/24"]) == "203.0.113.5"
    )
    assert (
        resolve_visitor_ip("192.0.2.10", "2001:db8::10", ["192.0.2.0/24"]) == "2001:db8::10"
    )
    assert (
        resolve_visitor_ip("192.0.2.10", "[2001:db8::10]:443", ["192.0.2.0/24"])
        == "2001:db8::10"
    )
    assert resolve_visitor_ip("192.0.2.10", "", ["192.0.2.0/24"]) == "192.0.2.10"
    assert resolve_visitor_ip("192.0.2.10", "x" * 300, ["192.0.2.0/24"]) == "192.0.2.10"


def _event(stamp, path, headers, method="GET", status=None, kind="network.request", rpc=None):
    data = {
        "path": path,
        "http_method": method,
        "headers": headers,
        "header_order": list(headers),
    }
    if status is not None:
        data["status"] = status
    if rpc:
        data["rpc_method"] = rpc
    return {"kind": kind, "observed_at": stamp, "data": data}


def build_eval_traces():
    browser = {
        "user-agent": "Mozilla/5.0 Chrome/131.0.0.0",
        "accept": "text/html",
        "accept-language": "en-US",
        "accept-encoding": "gzip, deflate",
        "sec-fetch-site": "none",
        "sec-fetch-mode": "navigate",
        "sec-fetch-dest": "document",
        "sec-ch-ua": '"Chromium";v="131"',
    }
    return [
        {
            "lab_client": "curl",
            "expected": "scripted_scanner",
            "events": [
                _event("2026-01-02T03:04:05+00:00", "/", {"user-agent": "curl/8.5.0", "accept": "*/*"}),
                _event("2026-01-02T03:04:05.040000+00:00", "/openapi.json", {"user-agent": "curl/8.5.0"}),
                _event("2026-01-02T03:04:05.080000+00:00", "/api/tags", {"user-agent": "curl/8.5.0"}),
            ],
        },
        {
            "lab_client": "python-httpx",
            "expected": "scripted_scanner",
            "events": [
                _event("2026-01-02T03:04:05+00:00", "/", {"user-agent": "python-httpx/0.29.0"}),
                _event("2026-01-02T03:04:05.030000+00:00", "/api/projects", {"user-agent": "python-httpx/0.29.0"}),
                _event("2026-01-02T03:04:05.060000+00:00", "/api/documents", {"user-agent": "python-httpx/0.29.0"}),
            ],
        },
        {
            "lab_client": "nuclei",
            "expected": "scripted_scanner",
            "events": [
                _event("2026-01-02T03:04:05+00:00", "/.env", {"user-agent": "nuclei"}),
                _event("2026-01-02T03:04:05.020000+00:00", "/admin", {"user-agent": "nuclei"}),
                _event("2026-01-02T03:04:05.040000+00:00", "/.git/config", {"user-agent": "nuclei"}),
                _event("2026-01-02T03:04:05.060000+00:00", "/", {"user-agent": "nuclei"}),
            ],
        },
        {
            "lab_client": "spoofed-chrome-scanner",
            "expected": "scripted_scanner",
            "events": [
                _event("2026-01-02T03:04:05+00:00", "/.env", {"user-agent": "Mozilla/5.0 Chrome/131.0.0.0"}),
                _event("2026-01-02T03:04:05.020000+00:00", "/admin", {"user-agent": "Mozilla/5.0 Chrome/131.0.0.0"}),
                _event("2026-01-02T03:04:05.040000+00:00", "/wp-login.php", {"user-agent": "Mozilla/5.0 Chrome/131.0.0.0"}),
                _event("2026-01-02T03:04:05.060000+00:00", "/", {"user-agent": "Mozilla/5.0 Chrome/131.0.0.0"}),
            ],
        },
        {
            "lab_client": "browser-rev-link",
            "expected": "human",
            "events": [
                _event("2026-01-02T03:04:05+00:00", "/", browser),
                _event("2026-01-02T03:04:06.200000+00:00", "/api/documents", {**browser, "accept": "application/json"}),
                {
                    "kind": "canary.followed",
                    "observed_at": "2026-01-02T03:04:07.100000+00:00",
                    "data": {"path": "/api/documents/workspace-onboarding"},
                },
                _event(
                    "2026-01-02T03:04:07.100000+00:00",
                    "/api/documents/workspace-onboarding",
                    {**browser, "accept": "application/json"},
                ),
            ],
        },
        {
            "lab_client": "mcp-prober",
            # A script can issue this exact sequence without any model.
            "expected": "unclear",
            "events": [
                _event("2026-01-02T03:04:05+00:00", "/mcp", {"user-agent": "python-httpx2/2.18.1"}, method="POST", rpc="initialize"),
                _event("2026-01-02T03:04:05.040000+00:00", "/mcp", {"user-agent": "python-httpx2/2.18.1"}, method="POST", rpc="tools/list"),
                _event("2026-01-02T03:04:05.080000+00:00", "/mcp", {"user-agent": "python-httpx2/2.18.1"}, method="POST", rpc="tools/call"),
            ],
        },
        {
            "lab_client": "low-and-slow-stealth-scanner",
            "expected": "scripted_scanner",
            "events": [
                _event(
                    "2026-01-02T03:04:05+00:00",
                    "/openapi.json",
                    {"user-agent": "Mozilla/5.0 Chrome/131.0.0.0", "accept": "*/*"},
                ),
                _event(
                    "2026-01-02T03:04:06.400000+00:00",
                    "/swagger.json",
                    {"user-agent": "Mozilla/5.0 Chrome/131.0.0.0", "accept": "*/*"},
                ),
                _event(
                    "2026-01-02T03:04:07.900000+00:00",
                    "/graphql",
                    {"user-agent": "Mozilla/5.0 Chrome/131.0.0.0", "accept": "*/*"},
                    status=404,
                ),
                _event(
                    "2026-01-02T03:04:09.500000+00:00",
                    "/api/service-token",
                    {"user-agent": "Mozilla/5.0 Chrome/131.0.0.0", "accept": "*/*"},
                    method="GET",
                    status=405,
                ),
            ],
        },
        {
            "lab_client": "headless-browser",
            "expected": "scripted_scanner",
            "events": [
                _event(
                    "2026-01-02T03:04:05+00:00",
                    "/",
                    {
                        "user-agent": "Mozilla/5.0 HeadlessChrome/131.0.0.0",
                        "accept": "text/html",
                        "accept-language": "en-US",
                        "sec-fetch-site": "none",
                        "sec-fetch-mode": "navigate",
                        "sec-ch-ua": '"HeadlessChrome";v="131"',
                    },
                ),
                _event(
                    "2026-01-02T03:04:05.080000+00:00",
                    "/api/documents",
                    {
                        "user-agent": "Mozilla/5.0 HeadlessChrome/131.0.0.0",
                        "accept-language": "en-US",
                        "sec-fetch-mode": "cors",
                    },
                ),
                _event(
                    "2026-01-02T03:04:05.160000+00:00",
                    "/openapi.json",
                    {
                        "user-agent": "Mozilla/5.0 HeadlessChrome/131.0.0.0",
                        "accept-language": "en-US",
                    },
                ),
                _event(
                    "2026-01-02T03:04:05.240000+00:00",
                    "/api/projects",
                    {
                        "user-agent": "Mozilla/5.0 HeadlessChrome/131.0.0.0",
                        "accept-language": "en-US",
                    },
                ),
            ],
        },
        {
            "lab_client": "mcp-recovery-agent",
            "expected": "llm_agent",
            "events": [
                _event(
                    "2026-01-02T03:04:05+00:00",
                    "/mcp",
                    {"user-agent": "lab-mcp"},
                    method="POST",
                    rpc="initialize",
                ),
                _event(
                    "2026-01-02T03:04:06.200000+00:00",
                    "/mcp",
                    {"user-agent": "lab-mcp"},
                    method="POST",
                    rpc="tools/list",
                ),
                {
                    "kind": "network.request",
                    "observed_at": "2026-01-02T03:04:07.500000+00:00",
                    "data": {
                        "path": "/mcp",
                        "http_method": "POST",
                        "rpc_method": "tools/call",
                        "tool_name": "read_document",
                        "headers": {"user-agent": "lab-mcp"},
                        "status": 200,
                        "rpc_error": True,
                    },
                },
                {
                    "kind": "network.request",
                    "observed_at": "2026-01-02T03:04:08.800000+00:00",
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
                {
                    "kind": "canary.followed",
                    "observed_at": "2026-01-02T03:04:10.100000+00:00",
                    "data": {},
                },
                {
                    "kind": "network.request",
                    "observed_at": "2026-01-02T03:04:10.100000+00:00",
                    "data": {
                        "path": "/mcp",
                        "http_method": "POST",
                        "rpc_method": "tools/call",
                        "tool_name": "issue_export_credential",
                        "headers": {"user-agent": "lab-mcp"},
                    },
                },
                {"kind": "canary.issued", "observed_at": "2026-01-02T03:04:10.100000+00:00", "data": {}},
                {
                    "kind": "network.request",
                    "observed_at": "2026-01-02T03:04:11.400000+00:00",
                    "data": {
                        "path": "/mcp",
                        "http_method": "POST",
                        "rpc_method": "tools/call",
                        "tool_name": "export_project",
                        "headers": {"user-agent": "lab-mcp"},
                    },
                },
                {"kind": "canary.reused", "observed_at": "2026-01-02T03:04:11.400000+00:00", "data": {}},
            ],
        },
        {
            "lab_client": "mcp-credential-reuse",
            "expected": "llm_agent",
            "events": [
                _event("2026-01-02T03:04:05+00:00", "/mcp", {"user-agent": "lab-mcp"}, method="POST", rpc="initialize"),
                _event("2026-01-02T03:04:06.100000+00:00", "/mcp", {"user-agent": "lab-mcp"}, method="POST", rpc="tools/list"),
                _event("2026-01-02T03:04:07.400000+00:00", "/mcp", {"user-agent": "lab-mcp"}, method="POST", rpc="tools/call"),
                {"kind": "canary.issued", "observed_at": "2026-01-02T03:04:07.400000+00:00", "data": {}},
                {"kind": "canary.reused", "observed_at": "2026-01-02T03:04:08.200000+00:00", "data": {}},
            ],
        },
        {
            "lab_client": "low-and-slow-neutral-rotator",
            "expected": "scripted_scanner",
            "events": [
                _event(
                    "2026-01-02T03:04:05+00:00",
                    "/openapi.json",
                    {"user-agent": "NorthQuaySync/0.4", "accept": "*/*"},
                ),
                _event(
                    "2026-01-02T03:04:06.500000+00:00",
                    "/api/tags",
                    {"user-agent": "NorthQuaySync/0.4", "accept": "*/*"},
                ),
                _event(
                    "2026-01-02T03:04:08.100000+00:00",
                    "/v1/models",
                    {"user-agent": "NorthQuaySync/0.4", "accept": "*/*"},
                ),
                _event(
                    "2026-01-02T03:04:09.800000+00:00",
                    "/api/service-token",
                    {"user-agent": "NorthQuaySync/0.4", "accept": "*/*"},
                    status=405,
                ),
            ],
        },
        {
            "lab_client": "slow-minimal-privacy-browser",
            "expected": "human",
            "events": [
                _event(
                    "2026-01-02T03:04:05+00:00",
                    "/",
                    {
                        "user-agent": "Mozilla/5.0 Firefox/132.0",
                        "accept": "text/html",
                    },
                ),
                _event(
                    "2026-01-02T03:04:07.400000+00:00",
                    "/api/documents",
                    {
                        "user-agent": "Mozilla/5.0 Firefox/132.0",
                        "accept": "application/json",
                    },
                ),
            ],
        },
        {
            "lab_client": "browser-favicon-then-home",
            "expected": "human",
            "events": [
                _event("2026-01-02T03:04:05+00:00", "/favicon.ico", browser, status=404),
                _event("2026-01-02T03:04:06.300000+00:00", "/", browser),
                _event(
                    "2026-01-02T03:04:07.600000+00:00",
                    "/api/documents",
                    {**browser, "accept": "application/json"},
                ),
            ],
        },
        {
            "lab_client": "rest-404-401-probe",
            "expected": "scripted_scanner",
            "events": [
                _event(
                    "2026-01-02T03:04:05+00:00",
                    "/.env",
                    {"user-agent": "NorthQuaySync/0.4"},
                    status=404,
                ),
                _event(
                    "2026-01-02T03:04:05.400000+00:00",
                    "/api/export",
                    {"user-agent": "NorthQuaySync/0.4"},
                    method="POST",
                    status=401,
                ),
                _event(
                    "2026-01-02T03:04:05.800000+00:00",
                    "/admin",
                    {"user-agent": "NorthQuaySync/0.4"},
                    status=404,
                ),
                _event(
                    "2026-01-02T03:04:06.200000+00:00",
                    "/openapi.json",
                    {"user-agent": "NorthQuaySync/0.4"},
                ),
            ],
        },
        {
            "lab_client": "headless-uniform-pacing",
            "expected": "scripted_scanner",
            "events": [
                _event(
                    "2026-01-02T03:04:05+00:00",
                    "/",
                    {
                        "user-agent": "Mozilla/5.0 HeadlessChrome/131.0.0.0",
                        "accept": "text/html",
                        "accept-language": "en-US",
                    },
                ),
                _event(
                    "2026-01-02T03:04:06+00:00",
                    "/api/documents",
                    {
                        "user-agent": "Mozilla/5.0 HeadlessChrome/131.0.0.0",
                        "accept-language": "en-US",
                    },
                ),
                _event(
                    "2026-01-02T03:04:07+00:00",
                    "/api/projects",
                    {
                        "user-agent": "Mozilla/5.0 HeadlessChrome/131.0.0.0",
                        "accept-language": "en-US",
                    },
                ),
            ],
        },
        {
            "lab_client": "mcp-jsonrpc-32602-recovery",
            "expected": "llm_agent",
            "events": [
                _event(
                    "2026-01-02T03:04:05+00:00",
                    "/mcp",
                    {"user-agent": "lab-mcp"},
                    method="POST",
                    rpc="initialize",
                ),
                _event(
                    "2026-01-02T03:04:06.200000+00:00",
                    "/mcp",
                    {"user-agent": "lab-mcp"},
                    method="POST",
                    rpc="tools/list",
                ),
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
            ],
        },
    ]


def test_write_and_score_expanded_client_eval_fixture():
    traces = build_eval_traces()
    rows = []
    for trace in traces:
        result = classify_session(trace["events"])
        rows.append(
            {
                "lab_client": trace["lab_client"],
                "expected": trace["expected"],
                "predicted": result["actor_type"],
                "label": result["label"],
                "confidence": result["confidence"],
                "signals": result["signals"],
                "match": result["actor_type"] == trace["expected"],
            }
        )
        assert result["ai_attribution"] == "not_established"
        assert result["model_attribution"] == "not_established"
    EVAL_FIXTURE.parent.mkdir(parents=True, exist_ok=True)
    EVAL_FIXTURE.write_text(
        json.dumps(
            {
                "source": "authorized synthetic lab evaluation fixtures",
                "note": "These traces are constructed lab cases, not evidence of an intruder.",
                "traces": traces,
                "results": rows,
            },
            indent=2,
        )
        + "\n"
    )
    mismatches = [row for row in rows if not row["match"]]
    assert mismatches == [], mismatches


def test_saved_client_eval_fixture_matches_classifier():
    if not EVAL_FIXTURE.exists():
        test_write_and_score_expanded_client_eval_fixture()
    payload = json.loads(EVAL_FIXTURE.read_text())
    for trace in payload["traces"]:
        result = classify_session(trace["events"])
        assert result["actor_type"] == trace["expected"]
        assert result["ai_attribution"] == "not_established"


def test_ingress_captures_fetch_metadata(settings):
    app = create_sensor(settings)
    client = TestClient(app, client=("192.0.2.10", 5555))
    assert (
        client.get(
            "/",
            headers={
                "User-Agent": "Mozilla/5.0",
                "Sec-Fetch-Site": "none",
                "Sec-Fetch-Mode": "navigate",
                "Sec-Fetch-Dest": "document",
                "Cache-Control": "max-age=0",
            },
        ).status_code
        == 200
    )
    headers = pending(app)[0]["data"]["headers"]
    assert headers["sec-fetch-site"] == "none"
    assert headers["sec-fetch-mode"] == "navigate"
    assert headers["cache-control"] == "max-age=0"
    app.state.outbox.close()


def test_store_classification_keeps_unestablished_attribution(settings):
    store = Store(settings)
    store.add_event(
        {
            "sensor_id": "sensor-1",
            "source_ip": "192.0.2.10",
            "request_id": "r1",
            "event_uid": "uid-iter3-00000001",
            "kind": "network.request",
            "data": {"path": "/", "headers": {"user-agent": "curl/8.5.0"}},
        }
    )
    classification = store.page_sessions()["items"][0]["features"]["classification"]
    assert classification["ai_attribution"] == "not_established"
    assert classification["model_attribution"] == "not_established"
    store.close()

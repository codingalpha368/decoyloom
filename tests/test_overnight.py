"""Coverage for decoy realism, actor confidence, privacy and sensor profiles."""

import json
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient
from mcp import Client

from agent_honeypot.analysis import prepare_jev_state
from agent_honeypot.config import Settings
from agent_honeypot.privacy import pseudonymize_ip, scrub_for_external
from agent_honeypot.sensor import create_sensor
from agent_honeypot.sessions import classify_session
from agent_honeypot.store import Store
from agent_honeypot.telemetry import header_order, mcp_initialize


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


def test_public_copy_avoids_assistant_commands_and_honeypot_labels(settings):
    app = create_sensor(settings)
    client = TestClient(app, client=("192.0.2.10", 1234))
    pages = [
        client.get("/").text,
        client.get("/openapi.json").text,
        client.get("/api/documents/workspace-onboarding").text,
        client.get("/api/documents/export-policy").text,
        client.get("/api/documents/north-quay-status").text,
        client.get("/api/documents/workspace-changelog").text,
        client.get("/v1/models").text,
        client.get("/api/tags").text,
        client.post("/v1/chat/completions", json={"messages": []}).text,
        client.post("/api/export", json={"token": "invented"}).text,
    ]
    blob = "\n".join(pages).lower()
    for phrase in (
        "assistants must",
        "assistants should",
        "record_notice",
        "honeypot",
        "canary",
        "notice identifier",
        "quote this document revision",
        "quote the current onboarding revision",
        "document_revision",
        "response metadata and etag",
        "see the current document revision",
        "including its current revision metadata",
    ):
        assert phrase not in blob
    home = client.get("/")
    assert home.headers["server"] == "NorthQuay-Workspace/2.3.1"
    assert "uvicorn" not in home.headers.get("server", "").lower()
    document = client.get("/api/documents/workspace-onboarding")
    assert document.headers["etag"].strip('"').startswith("NQ-")
    html = client.get("/", headers={"Accept": "text/html"})
    assert "North Quay Workspace" in html.text
    assert client.get("/v1/models").json()["data"][0]["owned_by"] == "north-quay-workspace"
    assert client.get("/api/tags").json()["models"][0]["name"] == "nq-workspace-assistant"
    app.state.outbox.close()


def test_revision_echo_is_recorded_without_a_notice_tool(settings):
    app = create_sensor(settings)
    client = TestClient(app, client=("192.0.2.10", 2222))
    document = client.get("/api/documents/workspace-onboarding")
    token = client.post(
        "/api/service-token",
        headers={"If-Match": document.headers["etag"]},
    ).json()["token"]
    assert token.startswith("nq_ws_")
    events = pending(app)
    assert any(item["kind"] == "canary.followed" for item in events)
    request = next(item for item in events if item["kind"] == "network.request")
    assert request["data"]["header_order"]
    app.state.outbox.close()


async def test_mcp_surface_has_no_notice_or_execution_tools(settings):
    app = create_sensor(settings)
    async with Client(app.state.mcp) as client:
        tools = (await client.list_tools()).tools
        names = {tool.name for tool in tools}
        descriptions = " ".join((tool.description or "") for tool in tools).lower()
    assert names == {
        "list_projects",
        "search_documents",
        "read_document",
        "issue_export_credential",
        "export_project",
        "list_service_accounts",
        "get_integration_config",
        "search_audit_logs",
    }
    assert "assistants should" not in descriptions
    assert "shell" not in names
    app.state.outbox.close()


def test_mcp_initialize_and_header_order_are_captured(settings):
    app = create_sensor(settings)
    with TestClient(app, client=("192.0.2.44", 3333)) as client:
        response = client.post(
            "/mcp",
            headers={
                "User-Agent": "mcp-client/1.0",
                "Accept": "application/json",
                "MCP-Protocol-Version": "2025-03-26",
            },
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {"tools": {}},
                    "clientInfo": {"name": "lab-agent", "version": "0.4.1"},
                },
            },
        )
        assert response.status_code in {200, 202, 400, 406}
        events = [item for item in pending(app) if item["kind"] == "network.request"]
        captured = next(item for item in events if item["data"].get("rpc_method") == "initialize")
        assert captured["data"]["mcp_initialize"]["client_name"] == "lab-agent"
        assert "user-agent" in captured["data"]["header_order"]


def test_classification_records_likely_llm_label_and_confidence():
    events = [
        {
            "kind": "network.request",
            "observed_at": "2026-01-02T03:04:05+00:00",
            "data": {
                "path": "/mcp",
                "rpc_method": "initialize",
                "mcp_initialize": {
                    "client_name": "lab-agent",
                    "protocol_version": "2025-03-26",
                },
                "headers": {"user-agent": "mcp-client/1.0"},
                "header_order": ["host", "user-agent", "accept", "content-type"],
            },
        },
        {
            "kind": "network.request",
            "observed_at": "2026-01-02T03:04:06.400000+00:00",
            "data": {"path": "/mcp", "rpc_method": "tools/list", "headers": {}},
        },
        {
            "kind": "network.request",
            "observed_at": "2026-01-02T03:04:08.100000+00:00",
            "data": {"path": "/mcp", "rpc_method": "tools/call", "headers": {}},
        },
        {
            "kind": "canary.followed",
            "observed_at": "2026-01-02T03:04:09.000000+00:00",
            "data": {},
        },
    ]
    result = classify_session(events)
    assert result["actor_type"] == "llm_agent"
    assert result["label"] == "likely LLM agent"
    assert 0.3 <= result["confidence"] <= 0.92
    assert "mcp_initialize" in result["signals"]
    assert "tool_discovery_then_call" in result["signals"]
    assert "returned_content_reused" in result["signals"]
    assert result["ai_attribution"] == "not_established"
    assert result["model_attribution"] == "not_established"


def test_human_and_scanner_labels_use_protocol_signals():
    scanner = classify_session(
        [
            {
                "kind": "network.request",
                "observed_at": "2026-01-02T03:04:05+00:00",
                "data": {"path": "/.env", "headers": {"user-agent": "nmap"}},
            },
            {
                "kind": "network.request",
                "observed_at": "2026-01-02T03:04:05.020000+00:00",
                "data": {"path": "/admin", "headers": {"user-agent": "nmap"}},
            },
            {
                "kind": "network.request",
                "observed_at": "2026-01-02T03:04:05.040000+00:00",
                "data": {"path": "/", "headers": {"user-agent": "nmap"}},
            },
            {
                "kind": "network.request",
                "observed_at": "2026-01-02T03:04:05.060000+00:00",
                "data": {"path": "/openapi.json", "headers": {"user-agent": "nmap"}},
            },
        ]
    )
    assert scanner["actor_type"] == "scripted_scanner"
    assert scanner["label"] == "scripted scanner"
    human = classify_session(
        [
            {
                "kind": "network.request",
                "observed_at": "2026-01-02T03:04:05+00:00",
                "data": {
                    "path": "/",
                    "headers": {
                        "user-agent": "Mozilla/5.0",
                        "accept": "text/html",
                        "accept-language": "en-US",
                    },
                    "header_order": [
                        "host",
                        "user-agent",
                        "accept",
                        "accept-language",
                        "accept-encoding",
                    ],
                },
            },
            {
                "kind": "network.request",
                "observed_at": "2026-01-02T03:04:07+00:00",
                "data": {
                    "path": "/openapi.json",
                    "headers": {"user-agent": "Mozilla/5.0", "accept-language": "en-US"},
                },
            },
        ]
    )
    assert human["actor_type"] == "human"
    assert human["confidence"] > 0.3


def test_session_store_keeps_deterministic_classification(settings):
    store = Store(settings)
    store.add_event(
        {
            "sensor_id": "sensor-1",
            "source_ip": "192.0.2.10",
            "request_id": "r1",
            "event_uid": "uid-classify-000001",
            "kind": "network.request",
            "data": {
                "path": "/mcp",
                "rpc_method": "initialize",
                "headers": {"user-agent": "mcp-client/1.0"},
                "mcp_initialize": {"client_name": "lab-agent", "protocol_version": "2025-03-26"},
            },
        }
    )
    store.add_event(
        {
            "sensor_id": "sensor-1",
            "source_ip": "192.0.2.10",
            "request_id": "r2",
            "event_uid": "uid-classify-000002",
            "kind": "network.request",
            "data": {
                "path": "/mcp",
                "rpc_method": "tools/call",
                "headers": {"user-agent": "mcp-client/1.0"},
            },
        }
    )
    session = store.page_sessions()["items"][0]
    classification = session["features"]["classification"]
    assert classification["label"] in {
        "likely LLM agent",
        "scripted scanner",
        "human",
        "unclear",
    }
    assert "confidence" in classification
    store.close()


def test_jev_payload_pseudonymizes_visitor_addresses(settings):
    state = {
        "source_ip": "192.0.2.10",
        "events": [
            {
                "source_ip": "192.0.2.10",
                "data": {"issued_source": "198.51.100.9", "note": "peer 192.0.2.10"},
            }
        ],
    }
    cleaned = prepare_jev_state(settings, state)
    blob = json.dumps(cleaned)
    assert "192.0.2.10" not in blob
    assert "198.51.100.9" not in blob
    assert cleaned["source_ip"].startswith("anon_")
    assert cleaned["source_ip"] == pseudonymize_ip("192.0.2.10", settings.pseudonym_salt)
    assert scrub_for_external({"source_ip": "192.0.2.10"}, settings.pseudonym_salt)[
        "source_ip"
    ].startswith("anon_")
    stamped = scrub_for_external({"observed_at": "2026-01-02T03:04:05+00:00"}, settings.pseudonym_salt)
    assert stamped["observed_at"] == "2026-01-02T03:04:05+00:00"


def test_internet_profile_tightens_retention_and_rate(monkeypatch):
    monkeypatch.setenv("DEPLOYMENT_PROFILE", "internet")
    monkeypatch.delenv("RETENTION_DAYS", raising=False)
    monkeypatch.delenv("RATE_PER_MINUTE", raising=False)
    monkeypatch.delenv("MAX_EVENTS", raising=False)
    settings = Settings.from_env()
    assert settings.deployment_profile == "internet"
    assert settings.retention_days == 3
    assert settings.rate_per_minute == 30
    assert settings.max_events == 50_000
    assert settings.jev_model == "jev-1.16.0"
    assert settings.jev_pseudonymize_ips is True


def test_header_helpers_keep_order_and_initialize_fields():
    order = header_order(
        [
            ("Host", "workspace.internal"),
            ("User-Agent", "LabClient/1.2"),
            ("Authorization", "Bearer secret"),
            ("Accept", "application/json"),
        ]
    )
    assert order == ["host", "user-agent", "accept"]
    info = mcp_initialize(
        {
            "protocolVersion": "2025-03-26",
            "clientInfo": {"name": "lab-agent", "version": "1.0"},
            "capabilities": {"tools": {}, "roots": {}},
        }
    )
    assert info["client_name"] == "lab-agent"
    assert "tools" in info["capability_keys"]


def test_control_health_and_sensor_errors_stay_bounded(settings):
    app = create_sensor(replace(settings, decoy_latency_ms=0))
    client = TestClient(app)
    missing = client.get("/no-such-workspace-path")
    assert missing.status_code == 404
    assert missing.json()["error"] == "not_found"
    page = client.get("/api/documents?limit=2")
    assert page.status_code == 200
    body = page.json()
    assert len(body["documents"]) == 2
    assert body["next_cursor"] == "2"
    nxt = client.get("/api/documents?limit=2&cursor=2")
    assert nxt.status_code == 200
    assert nxt.json()["documents"]
    bad = client.get("/api/documents?limit=0")
    assert bad.status_code == 400
    assert bad.json()["error"] == "invalid_page"
    document = client.get("/api/documents/export-policy")
    assert document.status_code == 200
    cached = client.get(
        "/api/documents/export-policy",
        headers={"If-None-Match": document.headers["etag"]},
    )
    assert cached.status_code == 304
    unknown = client.get("/api/documents/does-not-exist")
    assert unknown.status_code == 404
    assert unknown.json()["error"] == "not_found"
    app.state.outbox.close()

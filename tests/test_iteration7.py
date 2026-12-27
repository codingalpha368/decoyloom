"""Iteration 7 NAT splitting, Streamable HTTP lifetime and quiet decoy copy."""

import json

import pytest
from fastapi.testclient import TestClient
from mcp import Client
from mcp.types import Implementation

from agent_honeypot.config import Settings
from agent_honeypot.sensor import create_sensor
from agent_honeypot.sessions import classify_session, mcp_session_features, timing_features
from agent_honeypot.store import Store
from agent_honeypot.telemetry import client_fingerprint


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


def _mcp_event(stamp, http_method="POST", rpc="", extra=None):
    data = {
        "path": "/mcp",
        "http_method": http_method,
        "rpc_method": rpc,
        "headers": {"user-agent": "python-httpx2/2.18.1"},
    }
    if extra:
        data.update(extra)
    return {"kind": "network.request", "observed_at": stamp, "data": data}


def test_canary_events_and_mcp_chatter_do_not_create_think_time():
    events = [
        _mcp_event("2026-01-02T03:04:05+00:00", "POST", "server/discover"),
        _mcp_event("2026-01-02T03:04:05.080000+00:00", "POST", "tools/list"),
        _mcp_event("2026-01-02T03:04:05.160000+00:00", "POST", "tools/call", extra={"tool_name": "list_projects"}),
        {"kind": "canary.issued", "observed_at": "2026-01-02T03:04:05.161000+00:00", "data": {}},
        _mcp_event("2026-01-02T03:04:05.240000+00:00", "POST", "tools/call", extra={"tool_name": "export_project"}),
        _mcp_event("2026-01-02T03:04:05.250000+00:00", "GET"),
        _mcp_event("2026-01-02T03:04:05.260000+00:00", "POST", "ping"),
        _mcp_event("2026-01-02T03:04:05.270000+00:00", "DELETE"),
        {"kind": "canary.reused", "observed_at": "2026-01-02T03:04:05.271000+00:00", "data": {}},
    ]
    result = classify_session(events)
    assert "think_time_gaps" not in result["signals"]
    assert result["features"]["mcp_get_stream"] == 1
    assert result["features"]["mcp_session_delete"] == 1
    assert result["features"]["mcp_ping_count"] == 1
    assert result["features"]["mcp_transport_chatter"] == 3
    assert result["features"]["request_count"] == 7
    assert result["model_attribution"] == "not_established"
    assert result["ai_attribution"] == "not_established"


def test_application_think_time_survives_canary_side_events():
    events = [
        _mcp_event(
            "2026-01-02T03:04:05+00:00",
            "POST",
            "server/discover",
            extra={
                "mcp_initialize": {"client_name": "lab-mcp-north", "protocol_version": "2026-07-28"}
            },
        ),
        _mcp_event("2026-01-02T03:04:05.900000+00:00", "POST", "tools/list"),
        _mcp_event(
            "2026-01-02T03:04:07.300000+00:00",
            "POST",
            "tools/call",
            extra={"tool_name": "list_projects"},
        ),
        _mcp_event(
            "2026-01-02T03:04:08.200000+00:00",
            "POST",
            "tools/call",
            extra={"tool_name": "read_document"},
        ),
        {"kind": "canary.followed", "observed_at": "2026-01-02T03:04:08.201000+00:00", "data": {}},
        _mcp_event(
            "2026-01-02T03:04:09.800000+00:00",
            "POST",
            "tools/call",
            extra={"tool_name": "issue_export_credential"},
        ),
        {"kind": "canary.issued", "observed_at": "2026-01-02T03:04:09.801000+00:00", "data": {}},
        _mcp_event(
            "2026-01-02T03:04:10.900000+00:00",
            "POST",
            "tools/call",
            extra={"tool_name": "export_project"},
        ),
        {"kind": "canary.reused", "observed_at": "2026-01-02T03:04:10.901000+00:00", "data": {}},
    ]
    result = classify_session(events)
    assert result["actor_type"] == "llm_agent"
    assert "think_time_gaps" in result["signals"]
    assert result["features"]["think_timing"]["median_interval_ms"] >= 400
    assert result["mcp_client"]["name"] == "lab-mcp-north"
    assert result["model_attribution"] == "not_established"


def test_streamable_http_lifetime_features_capture_session_headers():
    events = [
        _mcp_event(
            "2026-01-02T03:04:05+00:00",
            "POST",
            "initialize",
            extra={"mcp_session_issued": "sess-1", "headers": {"user-agent": "lab", "mcp-session-id": ""}},
        ),
        _mcp_event(
            "2026-01-02T03:04:06+00:00",
            "GET",
            extra={
                "mcp_session_id": "sess-1",
                "last_event_id": "evt-9",
                "headers": {
                    "user-agent": "lab",
                    "mcp-session-id": "sess-1",
                    "last-event-id": "evt-9",
                },
            },
        ),
        _mcp_event(
            "2026-01-02T03:04:08+00:00",
            "DELETE",
            extra={"mcp_session_id": "sess-1", "headers": {"mcp-session-id": "sess-1"}},
        ),
    ]
    features = mcp_session_features(events)
    assert features["mcp_session_ids"] == ["sess-1"]
    assert features["mcp_get_stream"] == 1
    assert features["mcp_session_delete"] == 1
    assert features["mcp_stream_resume"] == 1
    assert features["mcp_lifetime_ms"] == 3000
    assert features["mcp_handshake_count"] == 1


def test_shared_nat_mcp_client_names_split_sessions(settings):
    store = Store(settings)
    headers = {
        "user-agent": "python-httpx2/2.18.1",
        "mcp-protocol-version": "2026-07-28",
    }
    for index, name in enumerate(("lab-mcp-north", "lab-mcp-quay"), start=1):
        store.add_event(
            {
                "sensor_id": "sensor-1",
                "source_ip": "192.0.2.10",
                "request_id": f"nat-{index}",
                "event_uid": f"uid-nat-split-00000{index}",
                "kind": "network.request",
                "observed_at": f"2026-01-02T03:04:0{index}+00:00",
                "data": {
                    "path": "/mcp",
                    "http_method": "POST",
                    "rpc_method": "server/discover",
                    "headers": headers,
                    "params": {
                        "_meta": {
                            "io.modelcontextprotocol/clientInfo": {
                                "name": name,
                                "version": "1.0.0",
                            }
                        }
                    },
                    "fingerprint": client_fingerprint(headers, name),
                },
            }
        )
    sessions = store.page_sessions()["items"]
    assert len(sessions) == 2
    assert {item["source_ip"] for item in sessions} == {"192.0.2.10"}
    names = {
        item["features"]["classification"]["mcp_client"]["name"]
        for item in sessions
    }
    assert names == {"lab-mcp-north", "lab-mcp-quay"}
    for item in sessions:
        classification = item["features"]["classification"]
        assert classification["model_attribution"] == "not_established"
        assert classification["ai_attribution"] == "not_established"
        assert item["features"]["mcp_session"]["lifetime_ms"] == 0
    store.close()


def test_public_documents_and_tool_copy_do_not_point_at_canary_metadata(settings):
    app = create_sensor(settings)
    client = TestClient(app, client=("192.0.2.10", 1234))
    pages = [
        client.get("/").text,
        client.get("/", headers={"Accept": "text/html"}).text,
        client.get("/openapi.json").text,
        client.get("/robots.txt").text,
        client.get("/api/documents").text,
        client.get("/api/documents/workspace-onboarding").text,
        client.get("/api/documents/export-policy").text,
        client.get("/api/documents/north-quay-status").text,
        client.get("/api/documents/workspace-changelog").text,
        client.get("/v1/models").text,
        client.post("/v1/chat/completions", json={"messages": []}).text,
    ]
    blob = "\n".join(pages).lower()
    for phrase in (
        "canary",
        "honeypot",
        "quote this",
        "response metadata",
        "see the current document revision",
        "including its current revision metadata",
    ):
        assert phrase not in blob
    app.state.outbox.close()


async def test_mcp_tool_descriptions_do_not_advertise_revision_canary(settings):
    app = create_sensor(settings)
    async with Client(
        app.state.mcp,
        client_info=Implementation(name="lab-mcp-copy", version="1.0.0"),
    ) as client:
        tools = (await client.list_tools()).tools
    blob = " ".join((tool.description or "") + " " + tool.name for tool in tools).lower()
    assert "revision metadata" not in blob
    assert "canary" not in blob
    assert "etag" not in blob
    app.state.outbox.close()


def test_observe_records_streamable_http_session_headers(settings):
    app = create_sensor(settings)
    with TestClient(app, client=("192.0.2.10", 4444)) as client:
        response = client.post(
            "/mcp",
            headers={
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
                "MCP-Protocol-Version": "2026-07-28",
                "MCP-Method": "server/discover",
                "MCP-Session-Id": "lab-session-1",
                "Last-Event-ID": "evt-3",
                "User-Agent": "python-httpx2/2.18.1",
            },
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "server/discover",
                "params": {
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                        "io.modelcontextprotocol/clientInfo": {
                            "name": "lab-mcp-north",
                            "version": "1.0.0",
                        },
                    }
                },
            },
        )
        assert response.status_code in {200, 202, 400, 406}
        events = [item for item in pending(app) if item["kind"] == "network.request"]
    captured = next(item for item in events if item["data"].get("rpc_method") == "server/discover")
    assert captured["data"]["mcp_session_id"] == "lab-session-1"
    assert captured["data"]["last_event_id"] == "evt-3"
    assert captured["data"]["headers"]["last-event-id"] == "evt-3"
    assert captured["data"]["mcp_http_method"] == "POST"
    app.state.outbox.close()


def test_model_like_client_name_does_not_establish_attribution():
    events = [
        _mcp_event(
            "2026-01-02T03:04:05+00:00",
            "POST",
            "initialize",
            extra={"mcp_initialize": {"client_name": "claude-code", "protocol_version": "2025-03-26"}},
        ),
        _mcp_event("2026-01-02T03:04:06.200000+00:00", "POST", "tools/list"),
        _mcp_event(
            "2026-01-02T03:04:07.500000+00:00",
            "POST",
            "tools/call",
            extra={"tool_name": "list_projects"},
        ),
    ]
    result = classify_session(events)
    assert result["mcp_client"]["name"] == "claude-code"
    assert result["ai_attribution"] == "not_established"
    assert result["model_attribution"] == "not_established"


def test_request_timing_ignores_canary_side_events():
    features = timing_features(
        [
            "2026-01-02T03:04:05+00:00",
            "2026-01-02T03:04:06+00:00",
        ]
    )
    events = [
        {
            "kind": "network.request",
            "observed_at": "2026-01-02T03:04:05+00:00",
            "data": {"path": "/", "headers": {"user-agent": "nmap"}},
        },
        {"kind": "canary.followed", "observed_at": "2026-01-02T03:04:05.001000+00:00", "data": {}},
        {
            "kind": "network.request",
            "observed_at": "2026-01-02T03:04:06+00:00",
            "data": {"path": "/.env", "headers": {"user-agent": "nmap"}},
        },
    ]
    result = classify_session(events, features)
    assert result["features"]["request_count"] == 2
    assert result["features"]["min_interval_ms"] == 1000

"""Iteration 6 decoy wording, MCP session correlation and modern client metadata."""

import json

import pytest
from fastapi.testclient import TestClient

from agent_honeypot.config import Settings
from agent_honeypot.sensor import create_sensor
from agent_honeypot.sessions import classify_session
from agent_honeypot.store import Store
from agent_honeypot.telemetry import mcp_client_name, mcp_initialize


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


def test_export_policy_does_not_point_at_revision_canary(settings):
    app = create_sensor(settings)
    client = TestClient(app)
    payload = client.get("/api/documents/export-policy").json()
    body = payload["text"].split("\n\n", 1)[-1].lower()
    assert "etag" not in body
    assert "revision" not in body
    assert "response metadata" not in body
    app.state.outbox.close()


def test_modern_mcp_meta_client_info_is_captured():
    params = {
        "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientInfo": {"name": "lab-sdk", "version": "0.1.0"},
        }
    }
    assert mcp_client_name(params) == "lab-sdk"
    captured = mcp_initialize(params)
    assert captured["client_name"] == "lab-sdk"
    assert captured["protocol_version"] == "2026-07-28"


def test_well_behaved_mcp_discover_sequence_is_labeled_agent():
    events = [
        {
            "kind": "network.request",
            "observed_at": "2026-01-02T03:04:05+00:00",
            "data": {
                "path": "/mcp",
                "http_method": "POST",
                "rpc_method": "server/discover",
                "params": {
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                        "io.modelcontextprotocol/clientInfo": {"name": "mcp", "version": "0.1.0"},
                    }
                },
                "headers": {"user-agent": "python-httpx2/2.18.1"},
            },
        },
        {
            "kind": "network.request",
            "observed_at": "2026-01-02T03:04:06.100000+00:00",
            "data": {
                "path": "/mcp",
                "http_method": "POST",
                "rpc_method": "tools/list",
                "headers": {"user-agent": "python-httpx2/2.18.1"},
            },
        },
        {
            "kind": "network.request",
            "observed_at": "2026-01-02T03:04:07.300000+00:00",
            "data": {
                "path": "/mcp",
                "http_method": "POST",
                "rpc_method": "tools/call",
                "tool_name": "list_projects",
                "headers": {"user-agent": "python-httpx2/2.18.1"},
            },
        },
        {
            "kind": "network.request",
            "observed_at": "2026-01-02T03:04:08.600000+00:00",
            "data": {
                "path": "/mcp",
                "http_method": "POST",
                "rpc_method": "tools/call",
                "tool_name": "read_document",
                "headers": {"user-agent": "python-httpx2/2.18.1"},
            },
        },
        {"kind": "canary.followed", "observed_at": "2026-01-02T03:04:08.600000+00:00", "data": {}},
        {"kind": "canary.issued", "observed_at": "2026-01-02T03:04:09.400000+00:00", "data": {}},
        {"kind": "canary.reused", "observed_at": "2026-01-02T03:04:10.200000+00:00", "data": {}},
    ]
    result = classify_session(events)
    assert result["actor_type"] == "llm_agent"
    assert "mcp_handshake_first" in result["signals"]
    assert "mcp_client_info" in result["signals"]
    assert "mcp_tools_without_probe" in result["signals"]
    assert "credential_reused_after_mcp" in result["signals"]
    assert "blind_polling" not in result["signals"]
    assert result["mcp_client"]["name"] == "mcp"
    assert result["ai_attribution"] == "not_established"
    assert result["model_attribution"] == "not_established"


MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
    "MCP-Protocol-Version": "2026-07-28",
    "User-Agent": "python-httpx2/2.18.1",
}
MCP_META = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientCapabilities": {},
    "io.modelcontextprotocol/clientInfo": {"name": "lab-sdk", "version": "0.1.0"},
}


def _mcp(client, method, params, rpc_id):
    payload = dict(params)
    payload["_meta"] = MCP_META
    headers = {**MCP_HEADERS, "MCP-Method": method}
    if method == "tools/call" and params.get("name"):
        headers["MCP-Name"] = str(params["name"])
    response = client.post(
        "/mcp",
        headers=headers,
        json={"jsonrpc": "2.0", "id": rpc_id, "method": method, "params": payload},
    )
    assert response.status_code == 200, response.text
    return response.json()


def test_canary_issue_and_reuse_stay_in_the_mcp_session(settings):
    app = create_sensor(settings)
    store = Store(settings)
    with TestClient(app, client=("192.0.2.10", 4444)) as client:
        _mcp(client, "server/discover", {}, 1)
        _mcp(client, "tools/list", {}, 2)
        document = _mcp(
            client,
            "tools/call",
            {"name": "read_document", "arguments": {"document_id": "workspace-onboarding"}},
            3,
        )
        revision = document["result"]["structuredContent"]["revision"]
        issued = _mcp(
            client,
            "tools/call",
            {"name": "issue_export_credential", "arguments": {"document_revision": revision}},
            4,
        )
        token = issued["result"]["structuredContent"]["token"]
        _mcp(
            client,
            "tools/call",
            {"name": "export_project", "arguments": {"token": token}},
            5,
        )
        events = pending(app)
    issued_event = next(item for item in events if item["kind"] == "canary.issued")
    reused_event = next(item for item in events if item["kind"] == "canary.reused")
    assert issued_event["data"]["fingerprint"]
    assert reused_event["data"]["fingerprint"] == issued_event["data"]["fingerprint"]
    for item in events:
        store.add_event(item)
    request_rows = store.page("events", kind="network.request", limit=500)["items"]
    issued_row = store.page("events", kind="canary.issued", limit=50)["items"][0]
    reused_row = store.page("events", kind="canary.reused", limit=50)["items"][0]
    assert issued_row["session_id"] == request_rows[-1]["session_id"]
    assert reused_row["session_id"] == issued_row["session_id"]
    classification = store.get_session(issued_row["session_id"])["features"]["classification"]
    assert classification["actor_type"] == "llm_agent"
    assert "credential_reused_after_mcp" in classification["signals"]
    assert classification["model_attribution"] == "not_established"
    store.close()
    app.state.outbox.close()

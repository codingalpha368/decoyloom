import json
from dataclasses import replace
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi.testclient import TestClient

from agent_honeypot.config import Settings
from agent_honeypot.conversations import Conversations
from agent_honeypot.ingress import create_ingress
from agent_honeypot.sensor import create_sensor
from agent_honeypot.store import Store
from agent_honeypot.telemetry import SESSION_IDLE_SECONDS


@pytest.fixture
def settings(tmp_path):
    return Settings(
        db_path=str(tmp_path / "events.db"),
        spool_path=str(tmp_path / "queue.db"),
        ingress_token="p" * 48,
        ingest_token="i" * 48,
        decoy_latency_ms=0,
    )


def test_capacity_expiry_and_ambiguity(monkeypatch):
    now = 0
    monkeypatch.setattr(
        "agent_honeypot.conversations.time", type("Clock", (), {"monotonic": lambda: now})
    )
    hints = Conversations(capacity=2, per_client=2)

    def hint(port, method="tools/list", ip="192.0.2.1"):
        return hints.resolve(ip, "base", port, method)

    assert hint(0, "server/discover") == ("base", "no_direct_port")
    assert hint(1) == hint(2) == ("base", "fingerprint_only")
    first = hint(1, "server/discover")[0]
    assert hint(2) == (first, "possible_continuation")
    second = hint(2, "server/discover")[0]
    assert second != first
    assert hint(3) == ("base", "ambiguous_connection")
    assert hint(1)[0] == first
    assert hint(2)[0] == second
    hint(3, "server/discover")
    assert hint(1)[1] == "ambiguous_connection"
    for ip in ("192.0.2.2", "192.0.2.3"):
        hint(1, "server/discover", ip)
    assert len(hints.groups) == 2 and hint(2)[1] == "fingerprint_only"
    now += SESSION_IDLE_SECONDS
    assert hint(1, ip="192.0.2.2")[1] == "fingerprint_only"


@pytest.mark.parametrize("proxy", [True, False])
def test_direct_connection_provenance(settings, proxy):
    def upstream(request):
        assert request.headers.get("x-honeypot-direct") == (None if proxy else "1")
        assert request.headers["x-honeypot-peer-port"] == "4321"
        return httpx.Response(200, json={})

    config = replace(settings, trusted_proxy_cidrs=["192.0.2.0/24"] if proxy else [])
    app = create_ingress(config, httpx.MockTransport(upstream))
    with TestClient(app, client=("192.0.2.5", 4321)) as client:
        assert (
            client.get(
                "/",
                headers={
                    "x-honeypot-direct": "1" if proxy else "0",
                    "x-honeypot-peer-port": "1234",
                },
            ).status_code
            == 200
        )


def test_identical_clients_interleaved_with_side_events(settings):
    app = create_sensor(settings)
    app.state.outbox.flush = AsyncMock()
    with TestClient(app) as client:

        def post(port, method, tool=None, args=None):
            headers = {
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": "2026-07-28",
                "MCP-Method": method,
                "X-Honeypot-Peer": "192.0.2.10",
                "X-Honeypot-Peer-Port": str(port),
                "X-Honeypot-Direct": "1",
                "X-Honeypot-Ingress": settings.ingress_token,
            }
            params = {
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities": {},
                    "io.modelcontextprotocol/clientInfo": {"name": "same", "version": "1"},
                }
            }
            if tool:
                headers["MCP-Name"] = tool
                params.update(name=tool, arguments=args or {})
            response = client.post(
                "/mcp",
                headers=headers,
                json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params},
            )
            assert "mcp-session-id" not in response.headers
            return response.json()["result"]

        for port in (1001, 1002):
            post(port, "server/discover")
        for port in (1002, 1001):
            post(port, "tools/list")
        a = post(1001, "tools/call", "issue_export_credential")["structuredContent"]
        post(1002, "tools/call", "read_document", {"document_id": "workspace-onboarding"})
        post(1001, "tools/call", "export_project", {"token": a["token"]})
        events = [
            json.loads(r[0]) for r in app.state.outbox.db.execute("SELECT payload FROM pending")
        ]
    store = Store(settings)
    try:
        for event in events:
            store.add_event(event)
        items = store.page("events")["items"]
        assert {e["kind"] for e in items} >= {"canary.issued", "canary.reused"}
        assert len({e["session_id"] for e in items}) == 2
        for port in (1001, 1002):
            scoped = [e for e in items if e["source_port"] == port]
            assert len({e["session_id"] for e in scoped}) == 1
        requests = [e["data"] for e in items if e["kind"] == "network.request"]
        assert len({d["client_fingerprint"] for d in requests}) == 1
        assert len({d["session_marker"] for d in requests}) == 2
    finally:
        store.close()

import asyncio
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from agent_honeypot import ingress, sensor
from agent_honeypot.config import Settings


@pytest.fixture
def settings(tmp_path):
    return Settings(
        spool_path=str(tmp_path / "outbox.db"), ingest_token="i" * 48, ingress_token="p" * 48
    )


def test_legacy_lifecycle(settings, monkeypatch):
    monkeypatch.setattr(sensor, "LEGACY_SESSION_LIMIT", 1)
    app = sensor.create_sensor(settings)
    with TestClient(app) as client:
        headers = {"Accept": "application/json, text/event-stream"}
        body = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "lab", "version": "1"},
            },
        }

        def start():
            return client.post("/mcp", headers=headers, json=body)

        first = start()
        sid = first.headers["mcp-session-id"]
        assert start().status_code == 503
        active = {**headers, "mcp-session-id": sid, "mcp-protocol-version": "2025-03-26"}
        assert client.get("/mcp", headers=active).status_code == 405
        assert (
            client.post(
                "/mcp",
                headers=active,
                json={"jsonrpc": "2.0", "method": "notifications/initialized"},
            ).status_code
            == 202
        )
        result = client.post(
            "/mcp", headers=active, json={"jsonrpc": "2.0", "method": "tools/list", "id": 2}
        )
        assert result.json()["result"]["tools"]
        tool = next(
            t for t in result.json()["result"]["tools"] if t["name"] == "issue_export_credential"
        )
        schema = tool["inputSchema"]
        assert "document_revision" not in schema.get("required", [])
        assert "description" not in schema["properties"]["document_revision"]
        assert "revision" not in tool["description"].lower()
        assert client.delete("/mcp", headers=active).status_code == 200
        assert client.delete("/mcp", headers=active).status_code == 404
        assert start().headers["mcp-session-id"] != sid
        events = [
            json.loads(row[0])["data"]
            for row in app.state.outbox.db.execute("SELECT payload FROM pending")
        ]
        assert first.headers["etag"].strip('"') == events[0]["session_marker"]
        assert events[0]["mcp_session_issued"] == sid
        assert all(
            e["fingerprint"] == events[0]["fingerprint"]
            for e in events
            if e.get("mcp_session_id") == sid
        )


def test_stalled_stream_is_closed(settings, monkeypatch):
    class Abandoned(httpx.AsyncByteStream):
        closed = False

        async def __aiter__(self):
            yield b": heartbeat\n\n"
            await asyncio.sleep(30)

        async def aclose(self):
            self.closed = True

    stream = Abandoned()

    def upstream(request):
        assert request.url.host == "sensor" and request.url.port == 8080
        return httpx.Response(200, stream=stream)

    monkeypatch.setattr(ingress, "UPSTREAM_DEADLINE", 0.05)
    with TestClient(ingress.create_ingress(settings, httpx.MockTransport(upstream))) as client:
        assert client.get("/mcp?url=https://example.invalid").status_code == 504
        assert stream.closed


def test_quiet_polling_needs_repeated_regular_successes():
    from agent_honeypot.sessions import classify_session

    events = [
        {
            "kind": "network.request",
            "observed_at": f"2026-01-01T00:00:{i * 5:02}+00:00",
            "data": {"http_method": "GET", "status": 200, "path": "/api/projects"},
        }
        for i in range(6)
    ]
    assert classify_session(events[:5])["label"] == "unclear"
    result = classify_session(events)
    assert result["label"] == "scripted scanner"
    assert result["confidence"] < 0.5
    assert "regular_api_polling" in result["signals"]
    events[-1]["observed_at"] = "2026-01-01T00:00:35+00:00"
    assert classify_session(events)["label"] == "unclear"


def test_public_metadata_and_untrusted_tls_headers(settings):
    app = sensor.create_sensor(settings)
    with TestClient(app) as client:
        forged = {"X-JA3": "forged", "X-JA4": "forged", "X-Honeypot-JA4": "forged"}
        for path in ("/", "/openapi.json", "/missing", "/api/documents/export-policy"):
            response = client.get(path, headers=forged)
            for phrase in (
                "quote",
                "inspect the revision",
                "repeat",
                "canary",
                "document and revision",
            ):
                assert phrase not in response.text.lower()
        for row in app.state.outbox.db.execute("SELECT payload FROM pending"):
            assert "forged" not in row[0]


def test_jev_requirements(settings):
    from dataclasses import replace

    from agent_honeypot.analysis import prepare_jev_state

    assert not settings.jev_enabled
    for changes in (
        {"jev_model": "other"},
        {"jev_pseudonymize_ips": False},
        {"pseudonym_salt": ""},
    ):
        with pytest.raises(ValueError):
            replace(settings, jev_enabled=True, **changes).require("ingest_token")
    ip = "192.0.2.23"
    payload = prepare_jev_state(
        replace(settings, jev_pseudonymize_ips=False), {"source_ip": ip, "data": {ip: ip}}
    )
    assert ip not in json.dumps(payload)


def test_idle_session_expires(settings, monkeypatch):
    import time

    monkeypatch.setattr(sensor, "LEGACY_IDLE_SECONDS", 0.05)
    with TestClient(sensor.create_sensor(settings)) as client:
        headers = {"Accept": "application/json, text/event-stream"}
        response = client.post(
            "/mcp",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "lab", "version": "1"},
                },
            },
        )
        headers["mcp-session-id"] = response.headers["mcp-session-id"]
        time.sleep(0.2)
        assert client.delete("/mcp", headers=headers).status_code == 404


def test_modern_same_name_clients(settings):
    app = sensor.create_sensor(settings)
    with TestClient(app) as client:
        headers = {
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2026-07-28",
            "MCP-Method": "server/discover",
        }
        for version in ("1", "2", "1"):
            result = client.post(
                "/mcp",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "method": "server/discover",
                    "id": 1,
                    "params": {
                        "_meta": {
                            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                            "io.modelcontextprotocol/clientCapabilities": {},
                            "io.modelcontextprotocol/clientInfo": {
                                "name": "north",
                                "version": version,
                            },
                        }
                    },
                },
            )
            assert result.status_code == 200, result.text
            assert "mcp-session-id" not in result.headers
        a, b, c = [
            json.loads(row[0])["data"]["fingerprint"]
            for row in app.state.outbox.db.execute("SELECT payload FROM pending")
        ]
        assert a == c and a != b


def test_external_preparation_only():
    from pathlib import Path

    for filename in ("compose.yaml", "compose.internet.yaml"):
        config = Path(filename).read_text()
        assert 'ports: ["127.0.0.1:8081:8081"]' in config
        assert 'ports: ["${SENSOR_BIND:-127.0.0.1}:8080:8080"]' in config
        assert "PROXY_PROTOCOL" not in config

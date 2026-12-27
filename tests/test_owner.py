import json
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient
from mcp import Client

from agent_honeypot.config import Settings
from agent_honeypot.control import create_control
from agent_honeypot.management import stdio_server
from agent_honeypot.sensor import create_sensor


@pytest.fixture
def settings(tmp_path):
    return Settings(
        db_path=str(tmp_path / "events.db"),
        spool_path=str(tmp_path / "queue.db"),
        read_token="r" * 48,
        ingest_token="i" * 48,
        admin_token="a" * 48,
        decoy_mcp=False,
    )


def test_authenticated_owner_visibility(settings):
    control = create_control(settings)
    sensor = create_sensor(settings)
    public = TestClient(sensor, client=("192.0.2.1", 12345))
    with TestClient(control) as owner:
        for path in ("/mcp", "/v1/events", "/v1/intelligence", "/openapi.json"):
            for key in ("", settings.ingest_token, settings.admin_token):
                assert (
                    owner.get(path, headers={"Authorization": "Bearer " + key}).status_code == 401
                )
        auth = {"Authorization": "Bearer " + settings.read_token}
        assert owner.get("/v1/intelligence", headers=list(auth.items()) * 2).status_code == 401
        assert owner.post("/ingest", headers=auth, json={}).status_code == 401
        assert owner.get("/v1/intelligence?minutes=0", headers=auth).status_code == 422
        assert public.post("/mcp", json={"method": "tools/list"}).status_code == 404
        assert "/mcp" not in public.get("/").text
        assert "/mcp" not in public.get("/", headers={"accept": "text/html"}).text
        assert public.get("/v1/intelligence", headers=auth).status_code == 404
        response = public.post(
            "/api/export",
            json={"command": "example --password=secretvalue", "token": "privatetoken"},
        )
        assert response.status_code == 401
        for row in sensor.state.outbox.db.execute("SELECT payload FROM pending"):
            assert "secretvalue" not in row[0] and "privatetoken" not in row[0]
            assert (
                owner.post(
                    "/ingest",
                    headers={"Authorization": "Bearer " + settings.ingest_token},
                    json=json.loads(row[0]),
                ).status_code
                == 200
            )
        summary = owner.get("/v1/intelligence", headers=auth).json()
        assert summary["ai_attribution"] == "not_established"
        assert summary["top_sources"][0]["source_ip"] == "192.0.2.1"
        alert = next(r for r in summary["rules"] if r["rule"] == "command_submitted")
        event = owner.get(f"/v1/events/{alert['evidence_id']}", headers=auth).json()["event"]
        assert event["data"]["submitted"]["command"].startswith("example")
        assert event["data"]["status"] == 401
    sensor.state.outbox.close()


async def test_owner_tools(settings):
    app = create_control(settings)
    store = app.state.store
    store.add_event(
        {
            "sensor_id": "east",
            "request_id": "test",
            "event_uid": "x" * 20,
            "source_ip": "192.0.2.1",
            "kind": "network.request",
            "data": {"path": "/api/projects"},
        }
    )
    sid = store.page("events")["items"][0]["session_id"]
    async with Client(app.state.mcp) as client:
        summary = await client.call_tool("get_intelligence", {})
        assert summary.structured_content["events"] == 1
        activity = await client.call_tool("session_activity", {"session_id": sid})
        assert activity.structured_content["items"][0]["session_id"] == sid
    store.close()


def test_stdio_token_stays_local(settings):
    with pytest.raises(ValueError):
        stdio_server(replace(settings, collector_url="http://example.invalid"))

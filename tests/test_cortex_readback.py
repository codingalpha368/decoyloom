import json

import httpx
import pytest

from agent_honeypot.cortex_readback import investigate, network_search, search

ALERT = {
    "id": 7,
    "sensor_id": "test",
    "source_ip": "192.0.2.3",
    "observed_at": "2026-01-01T10:00:00Z",
}


async def test_local_preview(tmp_path):
    def control(request):
        assert request.url.path == "/v1/alerts"
        return httpx.Response(200, json={"items": [ALERT]})

    async with httpx.AsyncClient(
        base_url="http://127.0.0.1", transport=httpx.MockTransport(control)
    ) as client:
        preview = await investigate(client, 7, "192.0.2.1", 8080, tmp_path, False)
        with pytest.raises(ValueError):
            await investigate(client, 6, "192.0.2.1", 8080, tmp_path, False)
    assert preview["timeframe"]["to"] - preview["timeframe"]["from"] == 240000
    assert "command_line" not in preview["query"]
    assert 'action_local_ip = "192.0.2.3"' in preview["query"]


@pytest.mark.parametrize("ip", ['1.2.3.4" | limit 100', "localhost", "https://invalid.example"])
def test_only_literal_addresses(ip):
    with pytest.raises(ValueError):
        network_search(ALERT | {"source_ip": ip}, "192.0.2.1", 8080)


async def test_xql_only(monkeypatch):
    calls = []

    async def immediate(_):
        pass

    monkeypatch.setattr("agent_honeypot.cortex_readback.asyncio.sleep", immediate)

    def cortex(request):
        calls.append(request.url.path)
        if len(calls) == 1:
            return httpx.Response(200, json={"reply": "test-id"})
        assert json.loads(request.content)["request_data"]["query_id"] == "test-id"
        if len(calls) == 2:
            return httpx.Response(200, json={"reply": {"status": "PENDING"}})
        row = {"agent_hostname": "test", "actor_process_command_line": "private"}
        return httpx.Response(
            200, json={"reply": {"status": "SUCCESS", "results": {"data": [row]}}}
        )

    async with httpx.AsyncClient(
        base_url="https://tenant.invalid", transport=httpx.MockTransport(cortex)
    ) as client:
        assert await search(client, network_search(ALERT, "192.0.2.1", 8080)) == [
            {"agent_hostname": "test"}
        ]
    assert (
        calls
        == ["/public_api/v1/xql/start_xql_query/"] + ["/public_api/v1/xql/get_query_results/"] * 2
    )

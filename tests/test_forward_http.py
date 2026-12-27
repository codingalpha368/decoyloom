import json
from contextlib import closing

import httpx
import pytest
from test_local_console import script


@pytest.fixture
def forward(monkeypatch):
    from pathlib import Path

    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    return script("forward_http")


def control_response(request):
    assert request.url.host == "127.0.0.1"
    common = {
        "observed_at": "2026-01-01T10:00:00Z",
        "sensor_id": "decoy",
        "session_id": "a" * 16,
        "source_ip": "192.0.2.3",
    }
    alert = dict(**common, id=4, event_id=5, severity="high", rule="canary_reused")
    event = dict(
        **common,
        id=5,
        event_uid="u",
        request_id="r",
        kind="canary.reused",
        data={},
    )
    req = event | {
        "id": 6,
        "kind": "network.request",
        "source_port": 32100,
        "data": {
            "path": "/api/files/private?token=private",
            "headers": {"authorization": "private", "user-agent": "private"},
            "params": {"token": "private"},
            "body": "private",
            "status": 200,
        },
    }
    session = {
        "investigation": {},
        "features": {"classification": {"mcp_client": {"name": "private"}}},
    }
    responses = {
        "alerts": {
            "items": [alert] if request.url.params.get("after_id") == "0" else [],
            "cursor_expired": False,
        },
        "5": {"event": event},
        "events": {"items": [event, req]},
        "a" * 16: {"session": session},
    }
    return httpx.Response(200, json=responses[request.url.path.split("/")[-1]])


@pytest.mark.parametrize("status", [200, 307, 500])
async def test_delivery(forward, tmp_path, status):
    sent = []

    def receive(request):
        assert request.url.path == "/logs/v1/event"
        assert request.headers["authorization"] == "collector"
        assert b"private" not in request.content
        payload = json.loads(request.content)
        assert len(payload["logs"]) == 1
        line = payload["logs"][0]["log"]
        assert line.startswith("CEF:0|North Quay|Agent Honeypot|2.3.1|canary_reused|")
        assert "spt=32100" in line and "act=/api/files/{id}" in line and "cn3=2" in line
        assert len(line.splitlines()) == 1
        sent.append(payload)
        return httpx.Response(
            status, json={"error": "false"}, headers={"Location": "https://invalid.example/"}
        )

    async with (
        httpx.AsyncClient(
            base_url="http://127.0.0.1", transport=httpx.MockTransport(control_response)
        ) as local,
        httpx.AsyncClient(
            base_url="https://receiver.example",
            headers={"Authorization": "collector"},
            transport=httpx.MockTransport(receive),
        ) as receiver,
    ):
        for attempt in range(2):
            with closing(forward.DeliveryLedger(tmp_path / "ledger.db")) as ledger:
                task = forward.batch(
                    local,
                    forward.collectors.Xsiam(receiver),
                    ledger,
                    tmp_path / "missing",
                    ledger.cursor(),
                    {"high"},
                )
                if status == 200:
                    await task
                    assert ledger.cursor() == 4
                else:
                    with pytest.raises(RuntimeError if attempt else httpx.HTTPStatusError):
                        await task
                    assert ledger.cursor() == 0
    assert len(sent) == 1


def test_http_target(forward):
    url = "https://api-example.xdr.eu.paloaltonetworks.com/logs/v1/event"
    assert forward.ENDPOINT.fullmatch(url)
    for invalid in [
        url + "?token=x",
        url.replace("https", "http"),
        url.replace(".com", ".com.evil.test"),
        url.replace("api-", "user@api-"),
    ]:
        assert not forward.ENDPOINT.fullmatch(invalid)


async def test_event_feed_separate_records_resume_and_redaction(forward, tmp_path):
    sent = []

    def read(request):
        assert request.url.path == "/v1/events"
        after = int(request.url.params["after_id"])
        items = [
            {
                "id": i,
                "sensor_id": "sensor",
                "event_uid": f"uid{i}",
                "session_id": "abc",
                "source_ip": "192.0.2.3",
                "kind": kind,
                "request_id": "shared",
                "observed_at": "2026-01-01T10:00:00Z",
                "data": {
                    "headers": {"user-agent": "private", "authorization": "private"},
                    "params": {"token": "private"},
                    "query": "private",
                    "path": "/api/files/private",
                    "canary_id": "private",
                    "body": "private",
                },
            }
            for i, kind in enumerate(("network.request", "canary.followed"), 1)
            if i > after
        ]
        return httpx.Response(200, json={"items": items, "cursor_expired": False})

    def receive(request):
        logs = json.loads(request.content)["logs"]
        assert len(logs) == 1
        line = logs[0]["log"]
        assert "private" not in line and "cs4=shared" in line and "cs2=parent" in line
        sent.append(line)
        return httpx.Response(200, json={"error": "false"})

    async with (
        httpx.AsyncClient(
            base_url="http://127.0.0.1", transport=httpx.MockTransport(read)
        ) as local,
        httpx.AsyncClient(
            base_url="https://receiver.example", transport=httpx.MockTransport(receive)
        ) as receiver,
    ):
        for _ in range(2):
            with closing(forward.DeliveryLedger(tmp_path / "events.db")) as ledger:
                await forward.events_batch(
                    local,
                    forward.collectors.Xsiam(receiver),
                    ledger,
                    ledger.cursor(),
                    parent=(7, "parent"),
                )
                assert ledger.cursor() == 2
    assert len(sent) == 2
    assert "cn2=1 " in sent[0] and "cn2=2 " in sent[1]
    assert "externalId=sensor:uid1 " in sent[0]


def test_allowlisted_protocol_metadata(forward):
    event = {
        "kind": "network.request",
        "sequence": 15,
        "data": {
            "response_bytes": 900,
            "sensor_duration_ms": 75,
            "sensor_http_version": "1.1",
            "rpc_method": "tools/call",
            "params": {
                "arguments": {
                    "query": "private",
                    "token": "private",
                    "private": "private",
                    "limit": 2,
                }
            },
            "mcp_initialize": {
                "protocol_version": "2025-11-25",
                "capability_keys": ["roots", "private"],
            },
            "document": {"id": "private"},
            "file_served": {"name": "review-actions.csv", "mode": "download"},
        },
    }
    projection = forward.event_metadata(event)
    assert projection["argument_types"] == {"query": "str", "token": "str", "limit": "int"}
    assert projection["capabilities"] == ["roots"]
    assert projection["mcp_protocol"] == "2025-11-25"
    assert projection["attachment"] == "review-actions.csv"
    assert projection["sensor_duration_ms"] == 75 and projection["response_bytes"] == 900
    assert "private" not in json.dumps(projection)
    assert "canary_id" not in forward.event_metadata(
        {"kind": "canary.reused", "data": {"canary_id": "private"}}
    )


def test_forwarder_health(forward, tmp_path):
    console = script("console")
    assert console.forwarding_status(tmp_path, 8) == {}
    with closing(forward.DeliveryLedger(tmp_path / "http-events.db")) as ledger:
        ledger.advance(6)
        forward.heartbeat(ledger, 23)
        status = console.forwarding_status(tmp_path, 8)["events"]
        assert status["id_gap"] == 2 and status["http_ms"] == 23 and status["state"] == "polling"
        with ledger.db:
            ledger.db.execute("UPDATE http_status SET poll=0")
        assert console.forwarding_status(tmp_path, 8)["events"]["state"] == "stale"
        ledger.prepare(7, {"correlation_id": "private"})
        ledger.finish(7, "needs_review")
        state = console.forwarding_status(tmp_path, 8)
        assert state["events"]["state"] == "review required"
        assert "private" not in json.dumps(state)


def test_revision_projection_and_fixed_related_names(forward):
    import hashlib

    marker = "NQ-" + "A" * 24
    data = {
        "served_revision": marker,
        "file_served": {"name": "survey-brief.txt", "mode": "mcp_preview"},
        "related_documents": ["records-index.csv", "access-review.json", "untrusted"],
    }
    meta = forward.event_metadata({"kind": "network.request", "data": data})
    assert meta["related_documents"] == ["records-index.csv"]
    echo = forward.event_metadata({"kind": "canary.followed", "data": {"marker": marker}})
    assert (
        meta["revision_sha256"]
        == echo["revision_sha256"]
        == hashlib.sha256(marker.encode()).hexdigest()
    )
    assert marker not in json.dumps(meta)
    assert "revision_sha256" not in forward.event_metadata(
        {"kind": "canary.followed", "data": {"marker": "fake"}}
    )


@pytest.mark.parametrize(
    "changes", [{"sensor_id": "another"}, {"source_ip": "192.0.2.9"}, {"session_id": "b" * 16}, {}]
)
async def test_request_join_needs_a_unique_matching_peer(forward, tmp_path, changes):
    def read(request):
        result = control_response(request)
        if request.url.path == "/v1/events":
            page = result.json()
            req = page["items"][-1]
            page["items"].insert(0, req | {"id": 7, "source_port": 12121} | changes)
            return httpx.Response(200, json=page)
        return result

    async with httpx.AsyncClient(
        base_url="http://127.0.0.1", transport=httpx.MockTransport(read)
    ) as client:
        alert = (await client.get("/v1/alerts?after_id=0")).json()["items"][0]
        record = await forward.enrich(client, alert, tmp_path / "unused")
    assert record["request_matched"] == bool(changes)
    assert record["source_port"] == (32100 if changes else None)


def test_typed_metadata_rejects_untrusted_values(forward):
    event = {
        "kind": "canary.reused",
        "data": {
            "canary_type": "api_key",
            "canary_scope": "private",
            "reuse_action": "private",
            "issued_surface": "private",
            "reuse_surface": "model",
            "cross_surface": "yes",
            "presented": True,
            "issued_request": "private",
        },
    }
    assert forward.event_metadata(event) == {
        "canary_type": "api_key",
        "reuse_surface": "model",
        "presented": True,
    }
    assert forward.event_metadata(event | {"kind": "network.request"}) == {}


@pytest.mark.parametrize("ids", [[1, 2, 3, 5], [1, 2, 3, 6], [1, 2, "private", 5]])
async def test_relay_cef_binding(forward, tmp_path, ids):
    def responder(request):
        result = control_response(request).json()
        if "session" in result:
            result["session"]["campaign"] = {
                "links": [{}, {}],
                "sessions": [{}, {}, {}],
                "truncated": False,
                "relays": [{"events": ids, "sessions": ["private"]}],
            }
        return httpx.Response(200, json=result)

    async with httpx.AsyncClient(
        base_url="http://127.0.0.1", transport=httpx.MockTransport(responder)
    ) as local:
        alert = (await local.get("/v1/alerts?after_id=0")).json()["items"][0]
        record = await forward.enrich(local, alert, tmp_path / "missing")
        line = forward.cef(record)
        assert "private" not in line
        assert ("relay_event_ids" in line) == (ids == [1, 2, 3, 5])

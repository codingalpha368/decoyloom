import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from fastapi.testclient import TestClient

from decoyloom import delivery, outbox
from decoyloom.config import Settings
from decoyloom.control import create_control
from decoyloom.outbox import Outbox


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


def test_private_delivery(settings):
    app = create_control(settings)
    box = Outbox(settings)
    report = box.snapshot()
    box.close()
    with TestClient(app) as client:
        store = app.state.store
        assert not store.intelligence()["delivery"]["sensors"]
        before = store.stats()
        read = {"Authorization": "Bearer " + settings.read_token}
        ingest = {"Authorization": "Bearer " + settings.ingest_token}

        def post(data):
            return client.post("/ingest", headers=ingest, json=data)

        assert client.post("/ingest", headers=read, json=report).status_code in (401, 403)
        for extra in ({"payload": "private"}, {"sequence": 2**63}, {"failed": "true"}):
            assert post(report | extra).status_code == 422
        for changes, status in [
            ({}, "current"),
            ({"pending": 2}, "backlog"),
            ({"failed": True}, "degraded"),
        ]:
            assert post(report | changes).is_success
            assert store.intelligence()["delivery"]["sensors"][0]["status"] == status
        later = datetime.now(UTC) + timedelta(seconds=delivery.STALE_SECONDS)
        assert delivery.summary(store.db, later, 1)["sensors"][0]["status"] == "stale"
        assert not delivery.summary(store.db, later + timedelta(days=2), 1)["sensors"]
        for i in range(65):
            assert post(report | {"sensor_id": str(i)}).is_success
        assert len(store.intelligence()["delivery"]["sensors"]) == 64
        assert store.stats() == before


async def test_delivery_failure(settings, monkeypatch):
    box = Outbox(settings)
    monkeypatch.setattr(outbox, "OUTBOX_LIMIT", 1)
    peer = {"source_ip": "192.0.2.1", "request_id": "private"}
    box.emit(peer, "network.request", {})
    with pytest.raises(RuntimeError):
        box.emit(peer, "network.request", {})
    reports = []
    status = 503

    def respond(request):
        data = json.loads(request.content)
        if "report" in data:
            reports.append(data)
        return httpx.Response(status)

    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as client:
        await box.flush(client)
        await box.heartbeat(client)
        await box.heartbeat(client)
        assert len(reports) == 1 and reports[0]["failed"]
        assert "private" not in str(reports) and "192.0.2" not in str(reports)
        assert box.pending() == 1
        status = 422
        await box.flush(client)
    box.close()
    box = Outbox(settings)
    assert box.snapshot()["overflow"] == box.snapshot()["quarantined"] == 1
    assert box.pending() == 0
    box.close()


async def test_backlog_fast_path_preserves_order_and_backs_off(settings):
    box = Outbox(settings)
    seen = []

    def accept(request):
        seen.append(json.loads(request.content)["sequence"])
        return httpx.Response(200 if len(seen) != 101 else 503)

    try:
        for i in range(102):
            box.emit({"source_ip": "192.0.2.1", "request_id": str(i)}, "network.request", {})
        async with httpx.AsyncClient(transport=httpx.MockTransport(accept)) as client:
            assert await box.flush(client)
            assert box.pending() == 2
            assert not await box.flush(client)
            assert box.pending() == 2
            assert not await box.flush(client)
            assert box.pending() == 0
        assert seen == [*range(1, 102), 101, 102]
    finally:
        box.close()

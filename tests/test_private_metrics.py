"""Private monitoring must stay independent of visitor data and owner privileges."""

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from decoyloom.config import Settings
from decoyloom.control import create_control


@pytest.fixture
def settings(tmp_path):
    return Settings(
        db_path=str(tmp_path / "events.db"),
        read_token="r" * 48,
        ingest_token="i" * 48,
        admin_token="a" * 48,
        metrics_token="m" * 48,
    )


def auth(token):
    return {"Authorization": "Bearer " + token}


def test_disabled_and_reused_secret(settings):
    for token in ("short", settings.read_token, settings.ingest_token, settings.admin_token):
        settings.metrics_token = token
        with pytest.raises(ValueError):
            create_control(settings)
    settings.metrics_token = ""
    with TestClient(create_control(settings)) as client:
        for secret in ("", settings.read_token):
            assert client.get("/metrics", headers=auth(secret)).status_code == 401


def test_private_metrics_access_and_minimization(settings):
    app = create_control(settings)
    with TestClient(app) as client:
        headers = auth(settings.metrics_token)
        for token in (settings.read_token, settings.ingest_token, settings.admin_token):
            assert client.get("/metrics", headers=auth(token)).status_code == 401
        assert client.get("/metrics").status_code == 401
        for path in ("/v1/events", "/v1/alerts", "/v1/intel/stix", "/v1/sessions"):
            assert client.get(path, headers=headers).status_code == 401
        for path in ("/ingest", "/mcp", "/v1/analysis/run"):
            assert client.post(path, headers=headers, json={}).status_code == 401

        def scrape():
            response = client.get("/metrics", headers=headers)
            assert response.status_code == 200
            assert response.headers["cache-control"] == "no-store"
            assert "version=0.0.4" in response.headers["content-type"]
            assert "private" not in response.text and "192.0.2.1" not in response.text
            return {
                k: int(v)
                for k, v in (
                    row.split() for row in response.text.splitlines() if not row.startswith("#")
                )
            }

        empty = scrape()
        assert empty["decoyloom_sensors"] == 0
        with app.state.store.db:
            app.state.store.add_event(
                {
                    "sensor_id": "private",
                    "source_ip": "192.0.2.1",
                    "kind": "canary.reused",
                    "event_uid": "private-event",
                    "request_id": "private-request",
                    "data": {},
                }
            )
        for i, pending in enumerate((0, 100, 10000)):
            report = {
                "report": "delivery.v1",
                "sensor_id": f"private-{i}",
                "pending": pending,
                "quarantined": 1,
                "overflow": 2,
                "sequence": 1,
                "failed": False,
            }
            assert client.post(
                "/ingest", headers=auth(settings.ingest_token), json=report
            ).is_success
        now = scrape()
        assert now.keys() == empty.keys()
        assert now["decoyloom_delivery_lag_max_ms"] >= 0
        assert now["decoyloom_worker_retries_buffered"] == 0
        assert now["decoyloom_investigations_overdue"] == 0
        assert now["decoyloom_sensors_current"] == now["decoyloom_sensors_degraded"] == 1
        assert now["decoyloom_sensors_backlog"] == 1
        assert now["decoyloom_max_pending_events"] == 10000
        assert now["decoyloom_reported_pending_events"] == 10100
        assert now["decoyloom_reported_quarantined_events"] == 3
        assert now["decoyloom_reported_overflow_events"] == 6
        assert now["decoyloom_retained_alerts"] == 1
        with app.state.store.db as db:
            db.execute(
                "UPDATE sensor_delivery SET received_at=?",
                ((datetime.now(UTC) - timedelta(minutes=1)).isoformat(),),
            )
            db.execute("DELETE FROM events")
        after = scrape()
        assert after["decoyloom_sensors_stale"] == 3
        assert after["decoyloom_events_highest_deleted_id"] == 1
        assert after["decoyloom_retained_alerts"] == 0

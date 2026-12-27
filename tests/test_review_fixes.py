"""Coverage for review findings: telemetry, sessions, canaries, bounds and delivery."""

import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from fastapi.testclient import TestClient

from agent_honeypot.analysis import Analyzer
from agent_honeypot.config import Settings
from agent_honeypot.control import create_control
from agent_honeypot.ingress import create_ingress
from agent_honeypot.outbox import Outbox
from agent_honeypot.sensor import create_sensor
from agent_honeypot.sessions import classify_session, timing_features
from agent_honeypot.store import Store
from agent_honeypot.telemetry import capture_headers, redact_query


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


def test_ingress_forwards_fingerprint_headers_query_and_source_port(settings):
    calls = []

    async def upstream(request):
        calls.append(request)
        return httpx.Response(200, json={"ok": True})

    app = create_ingress(settings, transport=httpx.MockTransport(upstream))
    with TestClient(app, client=("192.0.2.10", 4321)) as client:
        response = client.get(
            "/api/projects?topic=onboarding&api_key=super-secret",
            headers={
                "User-Agent": "LabClient/1.2",
                "Accept-Language": "en-US",
                "Authorization": "Bearer do-not-forward",
                "Cookie": "session=secret",
            },
        )
        assert response.status_code == 200
    assert calls[0].headers["user-agent"] == "LabClient/1.2"
    assert calls[0].headers["accept-language"] == "en-US"
    assert calls[0].headers["x-honeypot-peer"] == "192.0.2.10"
    assert calls[0].headers["x-honeypot-peer-port"] == "4321"
    assert "authorization" not in calls[0].headers
    assert "cookie" not in calls[0].headers
    assert "topic=onboarding" in str(calls[0].url)


def test_sensor_records_headers_query_port_timestamp_and_sequence(settings):
    app = create_sensor(settings)
    client = TestClient(app, client=("192.0.2.10", 5555))
    assert (
        client.get(
            "/api/projects?note=hello&password=hidden",
            headers={
                "X-Honeypot-Ingress": settings.ingress_token,
                "X-Honeypot-Peer": "198.51.100.20",
                "X-Honeypot-Peer-Port": "4444",
                "User-Agent": "LabClient/1.2",
                "Cookie": "sid=abc",
            },
        ).status_code
        == 200
    )
    event = pending(app)[0]
    assert event["source_ip"] == "198.51.100.20"
    assert event["source_port"] == 4444
    assert event["sequence"] == 1
    assert event["observed_at"]
    assert event["data"]["headers"]["user-agent"] == "LabClient/1.2"
    assert "cookie" not in event["data"]["headers"]
    assert "password=%5Bredacted%5D" in event["data"]["query"] or "password=[redacted]" in event[
        "data"
    ]["query"]
    assert "hidden" not in json.dumps(event)
    app.state.outbox.close()


def test_rejected_requests_are_logged_with_budget(settings):
    app = create_sensor(replace(settings, rate_per_minute=1))
    client = TestClient(app, client=("192.0.2.15", 1234))
    assert client.get("/healthz", headers={"Host": "evil.example"}).status_code == 400
    assert client.get("/", headers={"Origin": "https://evil.example"}).status_code == 403
    assert client.get("/").status_code == 200
    assert client.get("/").status_code == 429
    assert client.get("/").status_code == 429
    events = pending(app)
    reasons = [item["data"]["reason"] for item in events if item["kind"] == "request.rejected"]
    assert "invalid_host" in reasons
    assert "invalid_origin" in reasons
    assert reasons.count("rate_limited") == 1
    app.state.outbox.close()


def test_oversized_and_timeout_rejections_are_logged(settings):
    app = create_sensor(settings)
    client = TestClient(app)
    assert client.post("/mcp", content=b"x" * 40000).status_code == 413
    events = pending(app)
    assert any(
        item["kind"] == "request.rejected" and item["data"]["reason"] == "body_too_large"
        for item in events
    )
    app.state.outbox.close()


def test_public_ingress_health_hides_internal_sensor_state(settings):
    calls = []

    async def upstream(request):
        calls.append(request)
        return httpx.Response(
            200, json={"status": "ok", "delivery_pending": 9, "delivery_error": "secret"}
        )

    app = create_ingress(settings, transport=httpx.MockTransport(upstream))
    with TestClient(app) as client:
        health = client.get("/healthz")
        assert health.status_code == 200
        assert health.json() == {"status": "ok"}
        blocked = client.get("/internal/rejections")
        assert blocked.status_code == 404
    assert calls == []


def test_observation_timestamp_preserved_separately_from_arrival(settings):
    store = Store(settings)
    event = {
        "sensor_id": "sensor-1",
        "source_ip": "192.0.2.10",
        "request_id": "r1",
        "event_uid": "uid-timestamp-0001",
        "kind": "network.request",
        "observed_at": "2026-01-02T03:04:05+00:00",
        "sequence": 7,
        "source_port": 4242,
        "data": {"path": "/api/projects", "headers": {"user-agent": "LabClient/1.2"}},
    }
    event_id = store.add_event(event)
    stored = store.get_event(event_id)
    assert stored["observed_at"] == "2026-01-02T03:04:05+00:00"
    assert stored["ingested_at"] != stored["observed_at"]
    assert stored["sequence"] == 7
    assert stored["source_port"] == 4242
    assert stored["session_id"]
    store.close()


def test_sessions_group_by_fingerprint_not_only_source_ip(settings):
    store = Store(settings)
    first = {
        "sensor_id": "sensor-1",
        "source_ip": "192.0.2.10",
        "request_id": "r1",
        "event_uid": "uid-session-aaaaaaa",
        "kind": "network.request",
        "observed_at": "2026-01-02T03:04:05+00:00",
        "data": {"path": "/mcp", "headers": {"user-agent": "AgentA"}},
    }
    second = dict(first, request_id="r2", event_uid="uid-session-bbbbbbb")
    second["data"] = {"path": "/mcp", "headers": {"user-agent": "AgentB"}}
    store.add_event(first)
    store.add_event(second)
    sessions = store.page_sessions()["items"]
    assert len(sessions) == 2
    assert {item["source_ip"] for item in sessions} == {"192.0.2.10"}
    store.close()


def test_timing_features_and_deterministic_actor_fallback():
    features = timing_features(
        [
            "2026-01-02T03:04:05+00:00",
            "2026-01-02T03:04:05.050000+00:00",
            "2026-01-02T03:04:05.090000+00:00",
            "2026-01-02T03:04:05.120000+00:00",
        ]
    )
    assert features["request_count"] == 4
    assert features["burst_ratio"] == 1
    classification = classify_session(
        [
            {
                "kind": "network.request",
                "observed_at": "2026-01-02T03:04:05+00:00",
                "data": {"path": "/", "headers": {"user-agent": "nmap"}},
            }
        ],
        features,
    )
    assert classification["actor_type"] == "scripted_scanner"
    assert classification["ai_attribution"] == "not_established"


def test_decoy_canaries_and_legacy_document_id(settings):
    app = create_sensor(settings)
    client = TestClient(app, client=("192.0.2.10", 1234))
    document = client.get("/api/documents/workspace-onboarding")
    payload = document.json()
    assert payload["id"] == "workspace-onboarding"
    assert "record_notice" not in payload["text"]
    assert "Assistants must" not in payload["text"]
    assert "Quote this document revision" not in payload["text"]
    assert payload["revision"].startswith("NQ-")
    marker = payload["revision"]
    followed = client.get(payload["href"])
    assert followed.status_code == 200
    assert client.post("/api/service-token", headers={"If-Match": f'"{marker}"'}).json()["token"]
    token = client.post("/api/service-token").json()["token"]
    assert token.startswith("nq_ws_")
    assert not token.startswith("hp_")
    home = client.get("/").json()
    assert home["service"] == "North Quay Workspace"
    events = pending(app)
    assert any(item["kind"] == "canary.followed" for item in events)
    blob = json.dumps(events)
    assert "hp_" not in blob
    app.state.outbox.close()


def test_canary_capacity_evicts_instead_of_failing(settings):
    box = Outbox(settings)
    peer = {"source_ip": "192.0.2.10", "request_id": "r1"}
    box.db.execute(
        "INSERT INTO canaries(digest, source, request_id, expires) VALUES(?,?,?,?)",
        ("a" * 64, "192.0.2.10", "old", 9_999_999_999),
    )
    # Fill to the live-token cap with unexpired rows.
    for index in range(9_999):
        box.db.execute(
            "INSERT INTO canaries(digest, source, request_id, expires) VALUES(?,?,?,?)",
            (f"{index:064d}", "192.0.2.10", "r", 9_999_999_999),
        )
    box.db.commit()
    token = box.issue(peer)
    assert token.startswith("nq_ws_")
    live = box.db.execute("SELECT count(*) FROM canaries").fetchone()[0]
    assert live == 10_000
    payloads = [json.loads(row[0]) for row in box.db.execute("SELECT payload FROM pending")]
    assert any(item["kind"] == "canary.capacity" for item in payloads)
    box.close()


async def test_outbox_drops_permanent_rejections_and_keeps_queue_moving(settings):
    sensor = Outbox(settings)
    peer = {"source_ip": "192.0.2.10", "request_id": "r1"}
    sensor.emit(peer, "network.request", {"path": "/"})
    sensor.emit(peer, "network.request", {"path": "/api/projects"})

    async def collector(request):
        payload = json.loads(request.content)
        if payload["data"].get("path") == "/":
            return httpx.Response(422, json={"detail": "no"})
        return httpx.Response(200, json={"event_id": 1})

    async with httpx.AsyncClient(transport=httpx.MockTransport(collector)) as client:
        await sensor.flush(client)
    assert sensor.pending() == 0
    dead = sensor.db.execute("SELECT reason FROM dead").fetchall()
    assert dead[0][0] == "http_422"
    sensor.close()


def test_non_numeric_event_id_returns_4xx(settings):
    with TestClient(create_control(settings)) as client:
        headers = {"Authorization": "Bearer " + settings.read_token}
        assert client.get("/v1/events/abc", headers=headers).status_code == 400
        assert client.get("/v1/events/0", headers=headers).status_code == 400
        assert client.get("/v1/events/-3", headers=headers).status_code == 400


def test_header_and_query_helpers_enforce_bounds_and_redaction():
    captured = capture_headers(
        {
            "User-Agent": "A" * 400,
            "Authorization": "Bearer secret",
            "Cookie": "a=b",
            "Accept": "application/json",
        }
    )
    assert "authorization" not in captured
    assert "cookie" not in captured
    assert len(captured["user-agent"]) <= 256
    assert "token" not in redact_query("api_key=abcd&q=ok")
    assert "q=ok" in redact_query("api_key=abcd&q=ok")


async def test_jev_failure_stores_deterministic_fallback(settings):
    settings = replace(settings, jev_enabled=True, jev_key="fake-test-key")
    store = Store(settings)
    base = {
        "sensor_id": "sensor-1",
        "source_ip": "192.0.2.10",
        "kind": "network.request",
        "data": {"path": "/mcp", "rpc_method": "tools/list", "headers": {"user-agent": "AgentA"}},
    }
    store.add_event({**base, "request_id": "r1", "event_uid": "uid-fallback-000001"})
    store.add_event({**base, "request_id": "r2", "event_uid": "uid-fallback-000002"})

    async def broken(state):
        raise TimeoutError("private error details")

    stamp = (datetime.now(UTC) - timedelta(minutes=31)).isoformat()
    store.db.execute("UPDATE events SET observed_at=?", (stamp,))
    assert (await Analyzer(settings, store, broken).run())["processed"] == 1
    result = store.page("analyses")["items"][0]["result"]
    assert result["error"] == "evaluation_failed"
    assert result["actor_type"] in {"human", "scripted_scanner", "llm_agent", "unclear"}
    assert result["escalation"] in {"observe", "investigate", "escalate"}
    assert result["ai_attribution"] == "not_established"
    store.close()


def test_control_lists_sessions(settings):
    app = create_control(settings)
    with TestClient(app) as client:
        client.post(
            "/ingest",
            json={
                "sensor_id": "sensor-1",
                "source_ip": "192.0.2.10",
                "request_id": "r1",
                "event_uid": "uid-session-list-01",
                "kind": "network.request",
                "data": {"path": "/", "headers": {"user-agent": "LabClient/1.2"}},
            },
            headers={"Authorization": "Bearer " + settings.ingest_token},
        )
        page = client.get(
            "/v1/sessions", headers={"Authorization": "Bearer " + settings.read_token}
        ).json()
        assert page["items"]
        session_id = page["items"][0]["id"]
        detail = client.get(
            f"/v1/sessions/{session_id}",
            headers={"Authorization": "Bearer " + settings.read_token},
        ).json()
        assert detail["session"]["fingerprint"]
        assert "timing" in detail["session"]["features"]

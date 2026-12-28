import json
import secrets
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from fastapi.testclient import TestClient
from mcp import Client

from decoyloom.analysis import Analyzer
from decoyloom.config import Settings
from decoyloom.control import create_control
from decoyloom.outbox import Outbox
from decoyloom.security import redact
from decoyloom.sensor import create_sensor
from decoyloom.store import Store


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


def event(kind="network.request", data=None, source="192.0.2.10"):
    return {
        "sensor_id": "sensor-1",
        "source_ip": source,
        "request_id": secrets.token_hex(16),
        "event_uid": secrets.token_hex(16),
        "kind": kind,
        "data": data or {},
    }


def auth(token):
    return {"Authorization": "Bearer " + token}


def test_control_auth_scope_separation(settings):
    with TestClient(create_control(settings)) as client:
        assert client.get("/healthz").status_code == 200
        for path in ("/v1/events", "/v1/alerts", "/docs", "/openapi.json", "/v1/stats"):
            assert client.get(path).status_code == 401
            assert client.get(path, headers=auth(settings.ingest_token)).status_code == 401
            assert client.get(path, headers=auth(settings.read_token)).status_code == 200
        assert (
            client.post("/ingest", json=event(), headers=auth(settings.read_token)).status_code
            == 401
        )
        assert client.post("/v1/analysis/run", headers=auth(settings.read_token)).status_code == 401
        assert (
            client.post("/v1/analysis/run", headers=auth(settings.admin_token)).json()["status"]
            == "disabled"
        )
        assert client.post("/mcp", json={}, headers=auth(settings.ingest_token)).status_code == 401


def test_idempotent_ingestion_pagination_redaction(settings):
    with TestClient(create_control(settings)) as client:
        e = event(
            data={
                "password": "never-store",
                "nested": {"api_key": "never-store"},
                "rpc_method": "tools/list",
            }
        )
        first = client.post("/ingest", json=e, headers=auth(settings.ingest_token)).json()
        assert client.post("/ingest", json=e, headers=auth(settings.ingest_token)).json() == first
        client.post("/ingest", json=event(), headers=auth(settings.ingest_token))
        page = client.get("/v1/events?limit=1", headers=auth(settings.read_token)).json()
        assert page["has_more"]
        assert "never-store" not in json.dumps(page)
        next_page = client.get(
            f"/v1/events?after_id={page['next_after_id']}", headers=auth(settings.read_token)
        ).json()
        assert len(next_page["items"]) == 1
        assert (
            client.get(
                "/v1/events?source_ip=not-an-ip", headers=auth(settings.read_token)
            ).status_code
            == 422
        )
        assert (
            client.get("/v1/events?limit=501", headers=auth(settings.read_token)).status_code == 422
        )
        assert client.get("/v1/stats", headers=auth(settings.read_token)).json()["events"] == 2


def test_sensor_rest_canary_and_egress_spool(settings):
    app = create_sensor(settings)
    # No lifespan context: no background network delivery in this hermetic test.
    client = TestClient(app, client=("192.0.2.10", 1234))
    token = client.post("/api/service-token").json()["token"]
    assert client.post("/api/export", json={"token": token}).status_code == 200
    assert client.post("/api/export", json={"token": "invented"}).status_code == 401
    assert client.get("/v1/events").status_code in (404, 405)
    missing = client.get("/api/documents/anything")
    assert missing.status_code == 404
    assert missing.json()["error"] == "not_found"
    assert client.get("/api/documents/workspace-onboarding").json()["id"] == "workspace-onboarding"
    pending = app.state.outbox.db.execute("SELECT payload FROM pending").fetchall()
    events = [json.loads(r[0]) for r in pending]
    assert any(e["kind"] == "canary.reused" for e in events)
    assert token not in json.dumps(events)
    assert all(e["source_ip"] == "192.0.2.10" for e in events)
    app.state.outbox.close()


@pytest.mark.parametrize("control", [True, False])
def test_host_origin_body_limits(settings, control):
    app = create_control(settings) if control else create_sensor(settings)
    # Avoid lifecycle network delivery in this input validation test.
    client = TestClient(app)
    headers = auth(settings.ingest_token) if control else {}
    assert client.get("/healthz", headers={"Host": "evil.example"}).status_code == 400
    assert client.get("/healthz", headers={"Origin": "https://evil.example"}).status_code == 403
    assert (
        client.post(
            "/ingest" if control else "/mcp", content=b"x" * 40000, headers=headers
        ).status_code
        == 413
    )
    app.state.store.close() if control else app.state.outbox.close()


def test_sensor_rate_limit_and_spoofed_forwarded_ip(settings):
    app = create_sensor(replace(settings, rate_per_minute=2))
    client = TestClient(app, client=("192.0.2.15", 1234))
    assert client.get("/", headers={"X-Forwarded-For": "1.2.3.4"}).status_code == 200
    assert client.get("/").status_code == 200
    assert client.get("/").status_code == 429
    payload = json.loads(
        app.state.outbox.db.execute("SELECT payload FROM pending LIMIT 1").fetchone()[0]
    )
    assert payload["source_ip"] == "192.0.2.15"
    app.state.outbox.close()


def test_outbox_persists_and_canary_cross_source(settings):
    box = Outbox(settings)
    peer = {"source_ip": "192.0.2.10", "request_id": "r1"}
    token = box.issue(peer)
    assert box.use({"source_ip": "192.0.2.11", "request_id": "r2"}, token)
    box.close()
    box = Outbox(settings)
    assert box.pending() == 2
    assert box.use(peer, token)
    payloads = [json.loads(row[0]) for row in box.db.execute("SELECT payload FROM pending")]
    assert payloads[1]["data"]["cross_source"] is True
    box.close()


async def test_delivery_retry_and_dedup(settings):
    control = create_control(settings)
    sensor = Outbox(settings)
    peer = {"source_ip": "192.0.2.10", "request_id": "r1"}
    sensor.emit(peer, "network.request", {"rpc_method": "tools/list"})

    async def unavailable(request):
        return httpx.Response(503)

    async with httpx.AsyncClient(transport=httpx.MockTransport(unavailable)) as client:
        await sensor.flush(client)
    assert sensor.pending() == 1
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=control), base_url="http://control"
    ) as client:
        await sensor.flush(client)
    assert sensor.pending() == 0
    assert control.state.store.stats()["events"] == 1
    assert control.state.store.stats()["alerts"] == 1
    sensor.close()
    control.state.store.close()


def test_rule_alert_dedup_scanner_label_and_retention(settings):
    store = Store(replace(settings, known_scanners=["192.0.2.0/24"], max_events=100))
    for _ in range(110):
        store.add_event(event("canary.reused"))
    assert store.stats()["events"] == 100
    assert store.page("events")["items"][0]["authorization"] == "known_scanner"
    assert store.page("events", after_id=1)["cursor_expired"]
    # Deduplicated alert may be pruned with its evidence; new evidence creates a new alert.
    store.add_event(event("canary.reused"))
    alert = store.page("alerts")["items"][0]
    assert alert["severity"] == "high"
    assert "AI" not in alert["title"]
    store.close()


async def test_management_mcp_read_only_interoperability(settings):
    app = create_control(settings)
    app.state.store.add_event(event("canary.reused"))
    async with Client(app.state.mcp) as client:
        result = await client.list_tools()
        names = {t.name for t in result.tools}
        assert names == {
            "list_events",
            "get_event",
            "list_alerts",
            "list_analyses",
            "list_sessions",
            "get_session",
            "get_statistics",
            "session_activity",
            "get_intelligence",
            "export_stix_intel",
            "export_session_stix",
            "get_campaign_graph",
            "get_attack_timeline",
            "get_device_history",
            "get_investigation_report",
            "get_threat_intelligence",
            "compare_sessions",
            "get_sensor_health",
            "list_agent_reports",
            "list_deception_plans",
            "get_session_chains",
        }
        assert all(t.annotations.read_only_hint for t in result.tools)
        overview = await client.call_tool("get_intelligence", {})
        assert overview.structured_content["operations"]["control_worker_retries"] == []
        assert overview.structured_content["operations"]["overdue_investigations"] == 0
        response = await client.call_tool("list_alerts", {"limit": 10})
        assert not response.is_error
        assert response.structured_content["items"][0]["rule"] == "canary_reused"
        assert "untrusted" in response.structured_content["content_trust"]
        invalid = await client.call_tool("list_events", {"limit": 100000})
        assert invalid.is_error
    app.state.store.close()


async def test_jev_mocked_budget_failure_and_evidence(settings):
    settings = replace(settings, jev_enabled=True, jev_key="fake-test-key", jev_hourly_budget=1)
    store = Store(settings)
    store.add_event(event(data={"rpc_method": "tools/list"}))
    store.add_event(event(data={"rpc_method": "tools/call"}))
    calls = []

    async def judge(state):
        calls.append(state)
        return {"intent": "document_access", "confidence": 0.6}

    analyzer = Analyzer(settings, store, judge)
    assert (await analyzer.run())["processed"] == 0
    assert not calls
    stamp = (datetime.now(UTC) - timedelta(minutes=31)).isoformat()
    store.db.execute("UPDATE events SET observed_at=?", (stamp,))
    assert (await analyzer.run())["processed"] == 1
    assert calls[0]["evidence_event_ids"]
    assert store.page("analyses")["items"][0]["result"]["ai_attribution"] == "not_established"
    store.add_event(event("canary.reused"))
    assert (await analyzer.run())["processed"] == 0
    assert store.page("alerts")["items"][-1]["severity"] == "high"
    store.close()


async def test_jev_failure_does_not_remove_alerts(settings):
    settings = replace(settings, jev_enabled=True, jev_key="fake-test-key")
    store = Store(settings)
    store.add_event(event())
    store.add_event(event("canary.reused"))

    async def broken(state):
        raise TimeoutError("private error details")

    stamp = (datetime.now(UTC) - timedelta(minutes=31)).isoformat()
    store.db.execute("UPDATE events SET observed_at=?", (stamp,))
    assert (await Analyzer(settings, store, broken).run())["processed"] == 1
    assert store.page("analyses")["items"][0]["status"] == "failed"
    assert "private error" not in json.dumps(store.page("analyses"))
    assert store.stats()["alerts"] == 1
    store.close()


def test_no_credentials_or_executable_effects_in_returned_documents(settings):
    app = create_sensor(settings)
    client = TestClient(app)
    for path in ("/api/documents/etc%2Fpasswd", "/api/documents/workspace-onboarding"):
        response = client.get(path)
        assert "root:" not in response.text
    assert "sk-example" not in json.dumps(
        redact({"password": "sk-example", "data": "Bearer abcdef"})
    )
    assert redact(float("nan")) == "[non-finite number]"
    json.dumps(redact({"bad\ud800": "bad\ud800"}), ensure_ascii=False).encode("utf-8")
    app.state.outbox.close()


def test_missing_or_identical_secrets_fail_closed(settings):
    with pytest.raises(ValueError):
        create_control(replace(settings, read_token=""))
    with pytest.raises(ValueError):
        create_control(replace(settings, read_token=settings.ingest_token))


@pytest.mark.parametrize(
    "kind,data,rule",
    [
        ("network.request", {"path": "/openapi.json"}, "api_discovery"),
        ("network.request", {"path": "/api/projects"}, "api_invoked"),
        ("model.request", {"messages": []}, "model_endpoint_used"),
    ],
)
def test_rest_and_mock_inference_alerts(settings, kind, data, rule):
    store = Store(settings)
    store.add_event(event(kind, data))
    assert store.page("alerts")["items"][0]["rule"] == rule
    store.close()


def test_trusted_ingress_preserves_peer_and_rejects_spoofing(settings):
    app = create_sensor(settings)
    client = TestClient(app, client=("192.0.2.1", 1234))
    assert (
        client.get(
            "/", headers={"X-Honeypot-Ingress": "wrong", "X-Honeypot-Peer": "192.0.2.99"}
        ).status_code
        == 403
    )
    assert (
        client.get(
            "/",
            headers={"X-Honeypot-Ingress": settings.ingress_token, "X-Honeypot-Peer": "192.0.2.99"},
        ).status_code
        == 200
    )
    payloads = [
        json.loads(row[0]) for row in app.state.outbox.db.execute("SELECT payload FROM pending")
    ]
    assert any(item["kind"] == "request.rejected" for item in payloads)
    observed = next(item for item in payloads if item["kind"] == "network.request")
    assert observed["source_ip"] == "192.0.2.99"
    app.state.outbox.close()


def test_ingress_fixed_destination_and_header_overwrite(settings):
    from decoyloom.ingress import create_ingress

    calls = []

    async def upstream(request):
        calls.append(request)
        return httpx.Response(200, json={"ok": True})

    app = create_ingress(settings, transport=httpx.MockTransport(upstream))
    with TestClient(app, client=("192.0.2.10", 1234)) as client:
        assert (
            client.get(
                "/api/projects",
                headers={"X-Forwarded-For": "1.2.3.4", "Authorization": "Bearer do-not-forward"},
            ).status_code
            == 200
        )
        assert client.get("/%2F%2Fexample.com/path").status_code == 200
    assert all(r.url.host == "sensor" and r.url.port == 8080 for r in calls)
    assert calls[0].headers["x-honeypot-peer"] == "192.0.2.10"
    assert "authorization" not in calls[0].headers
    assert "x-forwarded-for" not in calls[0].headers


@pytest.mark.parametrize("linked", [False, True])
async def test_live_sdk_jev_contract_with_mock_transport(settings, linked):
    import httpx2

    from decoyloom.analysis import ACTORS, ESCALATIONS, INTENTS, evaluate_jev

    calls = []

    def provider(request):
        payload = json.loads(request.content)
        calls.append(payload)
        assert str(request.url) == "https://api.typesafe.ai/v1/systemone"
        return httpx2.Response(
            200,
            json={
                "model": "jev-test-fixture",
                "answers": {
                    **(
                        {
                            "campaign_intent": {
                                "type": "choice",
                                "choice": "data_transfer",
                                "confidence": 1,
                                "probabilities": {
                                    key: int(key == "data_transfer") for key in INTENTS
                                },
                            }
                        }
                        if linked
                        else {}
                    ),
                    "intent": {
                        "type": "choice",
                        "choice": "document_access",
                        "confidence": 1,
                        "probabilities": {key: int(key == "document_access") for key in INTENTS},
                    },
                    "response_following": {"type": "noul", "noul": 0.8},
                    "actor_type": {
                        "type": "choice",
                        "choice": "llm_agent",
                        "confidence": 0.7,
                        "probabilities": {key: int(key == "llm_agent") for key in ACTORS},
                    },
                    "escalation": {
                        "type": "choice",
                        "choice": "investigate",
                        "confidence": 0.6,
                        "probabilities": {key: int(key == "investigate") for key in ESCALATIONS},
                    },
                },
                "usage": {"input_tokens": 10, "output_tokens": 5},
            },
        )

    result = await evaluate_jev(
        replace(settings, jev_key="fake-test-key"),
        {
            "events": [],
            "relay_events": [{"data": {"path": "/private", "body": "secret"}}] * 4
            if linked
            else [],
        },
        transport=httpx2.MockTransport(provider),
    )
    assert result["intent"] == "document_access"
    assert result["response_following_probability"] == 0.8
    assert result["actor_type"] == "llm_agent"
    assert result["escalation"] == "investigate"
    assert result["model"] == "jev-test-fixture"
    assert result["ai_attribution"] == "not_established"
    assert "untrusted" in calls[0]["state"]["trust"]
    assert len(calls) == 1
    assert ("campaign_intent" in calls[0]["questions"]) == linked
    assert ("campaign_assessment" in result) == linked
    if linked:
        assert result["campaign_assessment"]["intent"] == "data_transfer"
        assert "/private" not in json.dumps(calls[0])


async def test_jev_session_advisory_through_management_mcp(settings):
    async def judge(state):
        blob = json.dumps(state)
        assert "private-value" not in blob
        assert "192.0.2.10" not in blob
        assert "deterministic" not in state
        assert state["source_ip"].startswith("anon_")
        assert state["events"][-1]["tool_name"] == "read_document"
        return {
            "model": "jev-1.16.0",
            "intent": "document_access",
            "actor_type": "llm_agent",
            "escalation": "escalate",
            "response_following_probability": 0.2,
        }

    app = create_control(replace(settings, jev_enabled=True, jev_key="test-key"), judge)
    store = app.state.store
    for rpc in ["server/discover", "tools/list", "tools/call"]:
        data = {
            "path": "/mcp",
            "rpc_method": rpc,
            "params": {"query": "private-value"},
            "headers": {"user-agent": "private-value"},
            "mcp_initialize": {"client_name": "private-value"},
        }
        if rpc == "tools/call":
            data["tool_name"] = "read_document"
        store.add_event(event(data=data))
    sid = store.page("events")["items"][-1]["session_id"]
    before = store.page("alerts")
    async with Client(app.state.mcp) as owner:

        async def read():
            report = await owner.call_tool("get_session", {"session_id": sid})
            return report.structured_content["session"]

        assert (await read())["jev_review"]["status"] == "not_reviewed"
        stamp = (datetime.now(UTC) - timedelta(minutes=31)).isoformat()
        store.db.execute("UPDATE events SET observed_at=?", (stamp,))
        assert (await app.state.analyzer.run())["processed"] == 1
        assert (await app.state.analyzer.run())["processed"] == 0
        session = await read()
        assert session["features"]["classification"]["actor_type"] == "unclear"
        assert session["jev_review"] == {
            "model": "jev-1.16.0",
            "status": "complete",
            "intent": "document_access",
            "through_event": 3,
            "actor_hypothesis": "llm_agent",
            "response_following_probability": 0.2,
            "review_suggestion": "escalate",
        }
        result = store.page("analyses")["items"][0]["result"]
        assert result["actor_type"] == "unclear"
        assert result["actor_hypothesis"] == "llm_agent"
        assert result["escalation"] == "observe"
        assert store.page("alerts") == before
    store.close()


def test_control_worker_retry_is_private_and_redacted(settings, monkeypatch):
    import asyncio
    import threading

    from decoyloom import recovery

    app = create_control(replace(settings, agent_provider="local"))
    recovered = threading.Event()
    calls = 0

    async def serve():
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("never-include-this")
        recovered.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(app.state.investigator, "serve", serve)
    monkeypatch.setattr(recovery, "delay", lambda attempt: 0)
    with TestClient(app) as client:
        assert recovered.wait(3)
        assert client.get("/v1/intelligence").status_code == 401
        result = client.get("/v1/intelligence", headers=auth(settings.read_token))
        assert result.status_code == 200 and "never-include-this" not in result.text
        operations = result.json()["operations"]
        assert operations["investigator_enabled"]
        (row,) = operations["control_worker_retries"]
        assert row["role"] == "investigator" and row["event"] == "worker_retry"
        assert set(row) == {"role", "event", "at", "wait_seconds"}

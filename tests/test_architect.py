import asyncio
import json
from contextlib import closing
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from fastapi.testclient import TestClient
from mcp import Client
from test_priority_c import pending
from test_system import auth, event

from agent_honeypot import architect
from agent_honeypot.agents import Orchestrator
from agent_honeypot.config import Settings
from agent_honeypot.control import create_control
from agent_honeypot.personas import PERSONAS, activate_persona, active_persona
from agent_honeypot.sensor import create_sensor
from agent_honeypot.store import Store


@pytest.fixture
def settings(tmp_path):
    previous = active_persona()
    yield Settings(
        db_path=str(tmp_path / "events.db"),
        spool_path=str(tmp_path / "spool.db"),
        read_token="r" * 48,
        ingest_token="i" * 48,
        ingress_token="p" * 48,
        admin_token="a" * 48,
        architect_mode="local",
    )
    activate_persona(previous)


async def test_rotation_and_restart(settings):
    start = datetime.now(UTC)
    with closing(Store(settings)) as store:
        worker = architect.Architect(store)
        assert sorted(await asyncio.gather(worker.run_due(start), worker.run_due(start))) == [
            False,
            True,
        ]
        assert worker.reports()["items"][0]["coverage"]["sampled_events"] == 0
    with closing(Store(settings)) as store:
        worker = architect.Architect(store)
        assert not await worker.run_due(start + timedelta(hours=5))
        for i in range(1, 28):
            assert await worker.run_due(start + timedelta(hours=i * 6))
        plans = worker.reports(24)["items"]
        assert len(plans) == 24
        assert {p["proposal"]["topic"] for p in plans[:4]} == set(architect.ROUTES)
        assert len({p["proposal"]["document"]["id"] for p in plans[:8]}) == 8
        assert store.db.execute("SELECT COUNT(*) FROM architecture_reviews").fetchone()[0] == 24
        assert not store.page("alerts")["items"]


@pytest.mark.parametrize("slug", PERSONAS)
async def test_catalog_coverage(settings, slug):
    settings.decoy_persona = slug
    app = create_sensor(settings)
    client = TestClient(app, client=("192.0.2.1", 1999))
    with closing(app.state.outbox):
        for i, (source, target) in enumerate(architect.ROUTES.values()):
            for name in (source, target):
                assert (
                    client.get(
                        "/api/documents/" + name, headers={"user-agent": f"script-{i}"}
                    ).status_code
                    == 200
                )
        events = pending(app)
    with closing(Store(settings)) as store:
        for record in events:
            store.add_event(record)
        worker = architect.Architect(store)
        assert await worker.run_due()
        report = worker.reports()["items"][0]
        assert report["status"] == "covered", report
        assert report["proposal"] is None
        for counts in report["coverage"]["routes"].values():
            assert counts["completions"] >= 1


async def test_partial_and_isolation(settings, monkeypatch):
    with closing(Store(settings)) as store:
        monkeypatch.setattr(architect, "SAMPLE", 2)
        source, target = architect.ROUTES["cloud_ownership"]

        def preview(name, marker):
            store.add_event(
                event(
                    data={
                        "file_served": {"name": name, "mode": "rest_preview"},
                        "status": 200,
                        "served_revision": marker,
                        "related_documents": [target],
                    }
                )
            )

        preview(source, "NQ-" + "A" * 24)
        preview(source, "NQ-" + "B" * 24)
        preview(target, "NQ-" + "A" * 24)
        worker = architect.Architect(store)
        assert await worker.run_due()
        item = worker.reports()["items"][0]
        assert item["coverage"]["partial"]
        assert item["coverage"]["routes"]["cloud_ownership"] == {
            "starts": 1,
            "offers": 1,
            "completions": 0,
        }
        assert item["proposal"]["topic"] == "cloud_ownership"
        assert "NQ-" not in json.dumps(item)


@pytest.mark.parametrize("provider", ["openai", "claude"])
@pytest.mark.parametrize("valid", [True, False])
async def test_shared_budget_no_raw_input(settings, provider, valid):
    settings = replace(
        settings,
        agent_provider=provider,
        agent_key="dedicated-key",
        agent_hourly_budget=1,
        agent_model="fixture",
        architect_mode="advisor",
    )
    calls = []

    def respond(request):
        calls.append(request)
        payload = json.loads(request.content)
        facts = json.loads(
            payload["input"] if provider == "openai" else payload["messages"][0]["content"]
        )
        assert set(facts) == set(architect.ROUTES)
        assert all(type(count) is int for v in facts.values() for count in v.values())
        assert not any(
            term in request.content
            for term in (b"192.0.", b"attacker", b"visitor.invalid", b"north-quay")
        )
        decision = json.dumps(
            {"topic": "release_review", "format": "minutes" if valid else "https://visitor.invalid"}
        )
        if provider == "openai":
            return httpx.Response(
                200,
                json={
                    "status": "completed",
                    "output": [
                        {"type": "message", "content": [{"type": "output_text", "text": decision}]}
                    ],
                },
            )
        return httpx.Response(
            200, json={"stop_reason": "end_turn", "content": [{"type": "text", "text": decision}]}
        )

    transport = httpx.MockTransport(respond)
    with closing(Store(settings)) as store:
        store.add_event(event(data={"body": "attacker https://visitor.invalid"}))
        worker = architect.Architect(store, transport)
        assert await worker.run_due()
        item = worker.reports()["items"][0]
        assert item["status"] == ("complete" if valid else "provider_failed")
        assert item["proposal"]["applied"] is False
        assert item["proposal"]["requires_review"]
        assert "visitor.invalid" not in json.dumps(item)
        if valid:
            assert item["proposal"]["topic"] == "release_review"
        store.add_event(event("canary.reused"))
        investigator = Orchestrator(store, transport)
        assert await investigator.run_one()
        assert investigator.reports()["items"][0]["status"] == "budget_exhausted"
        assert len(calls) == 1


async def test_owner_access(settings):
    app = create_control(settings)
    async with app.router.lifespan_context(app):
        await asyncio.sleep(0.01)
        changes = app.state.store.db.total_changes
        async with (
            httpx.AsyncClient(
                base_url="http://127.0.0.1:8081", transport=httpx.ASGITransport(app=app)
            ) as api,
            Client(app.state.mcp) as owner,
        ):
            for token in ("", settings.ingest_token, settings.admin_token):
                assert (
                    await api.get("/v1/deception-plans", headers=auth(token))
                ).status_code == 401
            api.headers.update(auth(settings.read_token))
            body = (await api.get("/v1/deception-plans")).raise_for_status().json()
            assert (
                body["items"][0]["proposal"]["document"]["id"]
                not in PERSONAS[settings.decoy_persona].files
            )
            assert (await owner.call_tool("list_deception_plans", {})).structured_content == body
            assert (await api.get("/v1/deception-plans?limit=25")).status_code == 422
            assert app.state.store.db.total_changes == changes


async def test_off_and_invalid_settings(settings):
    with closing(Store(replace(settings, architect_mode="off"))) as store:
        assert not await architect.Architect(store).run_due()
    for change in (
        {"architect_mode": "advisor"},
        {"architect_mode": "invalid"},
        {"architect_interval_hours": 0},
    ):
        with pytest.raises(ValueError):
            create_control(replace(settings, **change))


@pytest.mark.parametrize(
    "difference",
    [
        "session",
        "sensor",
        "earlier",
        "tied",
        "too_late",
        "error",
        "download",
        "no_offer",
        "other_persona",
        "delayed_source",
    ],
)
def test_preview_boundaries(settings, difference):
    source, target = architect.ROUTES["identity_review"]
    marker = "NQ-" + "A" * 24
    start = datetime.now(UTC) - timedelta(minutes=40)

    def preview(name):
        return event(
            data={
                "status": 200,
                "served_revision": marker,
                "fingerprint": "client",
                "file_served": {"name": name, "mode": "rest_preview"},
                "related_documents": [target],
            }
        )

    a, b = preview(source), preview(target)
    a["observed_at"] = start.isoformat()
    b["observed_at"] = (
        start + timedelta(seconds={"tied": 0, "earlier": -1, "too_late": 1900}.get(difference, 1))
    ).isoformat()
    if difference == "session":
        b["data"]["fingerprint"] = "another"
    if difference == "sensor":
        b["sensor_id"] = "another"
    if difference == "error":
        a["data"]["tool_error"] = True
    if difference == "download":
        b["data"]["file_served"]["mode"] = "download"
    if difference == "no_offer":
        a["data"]["related_documents"] = []
    if difference == "other_persona":
        a["data"]["served_revision"] = b["data"]["served_revision"] = "HG-" + "B" * 24
    with closing(Store(settings)) as store:
        for record in (b, a) if difference == "delayed_source" else (a, b):
            store.add_event(record)
        result = architect.coverage(store.db, PERSONAS["north-quay"], datetime.now(UTC))
        assert result["routes"]["identity_review"]["completions"] == int(
            difference == "delayed_source"
        )


async def test_restart_after_reserved_call(settings):
    settings = replace(
        settings,
        architect_mode="advisor",
        agent_provider="openai",
        agent_key="key",
        agent_model="fixture",
    )

    async def interrupted(request):
        raise asyncio.CancelledError

    with closing(Store(settings)) as store, pytest.raises(asyncio.CancelledError):
        await architect.Architect(store, httpx.MockTransport(interrupted)).run_due()
    with closing(Store(settings)) as store:
        worker = architect.Architect(store, httpx.MockTransport(interrupted))
        assert not await worker.run_due()
        assert worker.reports()["items"][0]["status"] == "local_reserved"
        assert store.db.execute("SELECT COUNT(*) FROM agent_charges").fetchone()[0] == 1

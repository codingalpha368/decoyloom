import asyncio
import json
from contextlib import closing
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from mcp import Client
from test_system import auth, event

from agent_honeypot.agents import Orchestrator
from agent_honeypot.config import Settings
from agent_honeypot.control import create_control
from agent_honeypot.store import Store


@pytest.fixture
def settings(tmp_path):
    return Settings(
        db_path=str(tmp_path / "events.db"),
        read_token="r" * 48,
        ingest_token="i" * 48,
        admin_token="a" * 48,
        agent_provider="local",
    )


def trigger(store, n=1):
    return store.add_event(
        event(
            "canary.reused",
            {
                "canary_id": str(n).zfill(16),
                "reuse_action": "export_project",
                "headers": {"user-agent": "never-send-me"},
                "body": "https://visitor.invalid/",
                "cross_surface": True,
                "ttp": ["cross_surface_canary_reuse"],
            },
            source=f"192.0.2.{n}",
        )
    )


async def test_local_reports(settings):
    app = create_control(settings)
    worker = app.state.investigator
    with closing(app.state.store) as store:
        store.add_event(event("canary.followed"))
        assert not await worker.run_one()
        first = trigger(store)
        assert len(store.page("alerts")["items"]) >= 3
        assert worker.reports()["pending"] == 1
        assert (await asyncio.gather(worker.run_one(), worker.run_one())).count(True) == 1
        second = trigger(store, 2)
        assert await worker.run_one()
        page = worker.reports(limit=1)
        assert page["has_more"] and page["next_after_event_id"] == first
        assert worker.reports(first)["items"][0]["event_id"] == second
        report = page["items"][0]
        assert report["proposal"]["applied"] is False
        assert report["proposal"]["draft"]["title"] == "Archive ownership"
        assert report["objective_hypothesis"] == "export_attempt"
        sid = report["session_id"]
        with store.db:
            store.db.execute("DELETE FROM events WHERE id=?", (second,))
        changes = store.db.total_changes
        async with (
            httpx.AsyncClient(
                base_url="http://127.0.0.1:8081", transport=httpx.ASGITransport(app=app)
            ) as api,
            Client(app.state.mcp) as owner,
        ):
            for token in ("", settings.ingest_token, settings.admin_token):
                assert (await api.get("/v1/agent-reports", headers=auth(token))).status_code == 401
            api.headers.update(auth(settings.read_token))
            body = (await api.get("/v1/agent-reports")).raise_for_status().json()
            assert body["items"] == [report]
            assert (await owner.call_tool("list_agent_reports", {})).structured_content == body
            assert (await api.get("/v1/agent-reports?limit=51")).status_code == 422
            item = (
                await owner.call_tool("get_investigation_report", {"session_id": sid})
            ).structured_content
            assert item["agent_report"] == report
        assert store.db.total_changes == changes


@pytest.mark.parametrize("provider", ["openai", "claude"])
async def test_cloud_contract_and_restart_budget(settings, provider):
    settings = replace(
        settings,
        agent_provider=provider,
        agent_key="provider-secret",
        agent_model="test-model",
        agent_hourly_budget=1,
    )
    calls = []

    def respond(request):
        calls.append(request)
        payload = json.loads(request.content)
        assert payload["model"] == "test-model"
        decision = json.dumps(
            {
                "objective": "export_attempt",
                "pivot": "similar_workflows",
                "exercise": "release_review",
            }
        )
        if provider == "openai":
            assert str(request.url) == "https://api.openai.com/v1/responses"
            assert request.headers["authorization"] == "Bearer provider-secret"
            assert payload["store"] is False
            facts = json.loads(payload["input"])
            response = {
                "status": "completed",
                "output": [
                    {"type": "message", "content": [{"type": "output_text", "text": decision}]}
                ],
            }
        else:
            assert str(request.url) == "https://api.anthropic.com/v1/messages"
            assert request.headers["x-api-key"] == "provider-secret"
            facts = json.loads(payload["messages"][0]["content"])
            response = {"stop_reason": "end_turn", "content": [{"type": "text", "text": decision}]}
        assert all(type(v) in (bool, int) for v in facts.values())
        assert not any(
            term in request.content
            for term in (b"192.0.", b"never-send", b"visitor.invalid", b"provider-secret")
        )
        return httpx.Response(200, json=response)

    with closing(Store(settings)) as store:
        trigger(store)
        worker = Orchestrator(store, httpx.MockTransport(respond))
        await worker.run_one()
        result = worker.reports()["items"][0]
        assert result["decision_source"] == provider and result["findings"]["similarity_only"]
        assert result["proposal"]["draft"]["title"] == "Release checkpoint"
        with store.db:
            store.db.execute("DELETE FROM events")
    with closing(Store(settings)) as store:
        trigger(store, 2)
        worker = Orchestrator(store, httpx.MockTransport(respond))
        assert await worker.run_one()
        assert worker.reports()["items"][0]["status"] == "budget_exhausted"
        assert len(calls) == 1


@pytest.mark.parametrize("failure", ["redirect", "timeout", "invalid", "oversized", "refusal"])
async def test_failure_falls_back(settings, failure):
    settings = replace(
        settings, agent_provider="openai", agent_key="provider-secret", agent_model="fixture"
    )
    calls = []

    def respond(request):
        calls.append(request)
        if failure == "redirect":
            return httpx.Response(307, headers={"Location": "https://visitor.invalid"})
        if failure == "timeout":
            raise httpx.ReadTimeout("provider-secret")
        if failure == "oversized":
            return httpx.Response(200, content=b" " * 65537)
        content = (
            {"type": "refusal"}
            if failure == "refusal"
            else {
                "type": "output_text",
                "text": json.dumps({"pivot": "shell", "exercise": "none", "objective": "unclear"}),
            }
        )
        return httpx.Response(
            200, json={"status": "completed", "output": [{"type": "message", "content": [content]}]}
        )

    with closing(Store(settings)) as store:
        trigger(store)
        worker = Orchestrator(store, httpx.MockTransport(respond))
        assert await worker.run_one()
        assert not await worker.run_one()
        assert len(calls) == 1
        report = worker.reports()["items"][0]
        assert report["status"] == "provider_failed" and report["decision_source"] == "local"
        assert "provider-secret" not in json.dumps(report)
        assert store.page("alerts")["items"][0]["severity"] == "high"


async def test_disabled_and_recovery(settings):
    with closing(Store(replace(settings, agent_provider="off"))) as store:
        trigger(store)
        assert not await Orchestrator(store).run_one()
    with closing(Store(settings)) as store:
        worker = Orchestrator(store)
        assert worker.reports()["pending"] == 0
        trigger(store, 2)
        with store.db:
            store.db.execute(
                "UPDATE agent_jobs SET started=?",
                ((datetime.now(UTC) - timedelta(minutes=2)).isoformat(),),
            )
        assert await worker.run_one()
        assert worker.reports()["items"][0]["status"] == "interrupted"


@pytest.mark.parametrize(
    "options",
    [
        {"agent_provider": "external"},
        {"agent_hourly_budget": 101},
        {"agent_provider": "openai", "agent_key": "r" * 48, "agent_model": "fixture"},
        {"agent_provider": "claude", "agent_key": "abc", "agent_model": "https://visitor.invalid"},
    ],
)
def test_bad_configuration(settings, options):
    with pytest.raises(ValueError):
        create_control(replace(settings, **options))


@pytest.mark.parametrize("changed", [False, True])
async def test_no_cloud_on_changed_provider_or_zero_budget(settings, changed):
    cloud = replace(
        settings,
        agent_provider="claude",
        agent_key="distinct-key",
        agent_model="fixture",
        agent_hourly_budget=int(changed),
    )
    with closing(Store(settings if changed else cloud)) as store:
        trigger(store)
    with closing(Store(cloud)) as store:

        def forbidden(request):
            pytest.fail("No network request allowed")

        worker = Orchestrator(store, httpx.MockTransport(forbidden))
        assert await worker.run_one()
        report = worker.reports()["items"][0]
        assert report["status"] == ("provider_changed" if changed else "budget_exhausted")
        assert report["decision_source"] == "local"


def test_reject_unsupported_export_and_untrusted_fields():
    from agent_honeypot.advisors import validated

    decision = {"objective": "export_attempt", "pivot": "session_history", "exercise": "none"}
    with pytest.raises(ValueError):
        validated(decision, {"export_requested": False})
    with pytest.raises(ValueError):
        validated({**decision, "action": "publish"}, {"export_requested": True})


async def test_passive_history_is_private_temporary_and_evidence_bound(
    settings, tmp_path, monkeypatch
):
    import os

    from agent_honeypot import incident

    path = tmp_path / "groups.json"
    monkeypatch.setattr(incident, "SNAPSHOT", path)
    with closing(Store(settings)) as store:
        first = event(data={"path": "/"}, source="192.0.2.2")
        earlier = store.add_event(first)
        current = event(
            data={"path": "/", "headers": {"user-agent": "never-send-me"}}, source="192.0.2.1"
        )
        now = store.add_event(current)
        last = trigger(store)
        worker = Orchestrator(store)
        assert await worker.run_one()

        def report():
            return worker.reports()["items"][0]["incident"]

        assert report()["passive_history"]["status"] == "insufficient_evidence"
        assert last in [r["event_id"] for r in report()["timeline"]]
        assert report()["recommended_actions"]
        group = [[earlier, first["event_uid"]], [now, current["event_uid"]]]

        def publish(groups, sensor="sensor-1"):
            path.write_text(json.dumps({"sensor": sensor, "groups": groups}))

        publish([group])
        history = report()["passive_history"]
        assert history["status"] == "prior_tag_match"
        assert history["previous"][0]["last_event_id"] == earlier
        assert first["event_uid"] not in json.dumps(report())
        assert (
            "prior_tag_match" not in store.db.execute("SELECT report FROM agent_jobs").fetchone()[0]
        )
        separated = report()
        prior_session = history["previous"][0]["session_id"]
        separated["sessions"].append(prior_session)
        publish([[group[0]], [group[1]]])
        incident.enrich(store.db, {"incident": separated, "event_id": last}, incident.snapshot())
        assert separated["passive_history"]["status"] == "conflicting_observations"
        assert not separated["passive_history"]["previous"]
        publish([group], "another-sensor")
        assert report()["passive_history"]["status"] == "insufficient_evidence"
        publish([group, group])
        assert incident.snapshot() is None
        publish([[[earlier, "wrong-uid"], group[1]]])
        assert report()["passive_history"]["status"] == "no_prior_match_in_sample"
        os.utime(path, (1, 1))
        assert incident.snapshot() is None
        path.write_text("invalid")
        assert incident.snapshot() is None

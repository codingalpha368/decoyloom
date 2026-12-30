from contextlib import closing
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from mcp import Client
from test_evidence_links import pair
from test_priority_c import pending

from decoyloom.config import Settings
from decoyloom.control import create_control
from decoyloom.personas import PERSONAS, activate_persona, active_persona
from decoyloom.sensor import create_sensor
from decoyloom.store import Store


@pytest.fixture
def settings(tmp_path):
    previous = active_persona()
    yield Settings(
        db_path=str(tmp_path / "events.db"),
        spool_path=str(tmp_path / "queue.db"),
        ingest_token="i" * 48,
        read_token="r" * 48,
        admin_token="a" * 48,
        ingress_token="p" * 48,
    )
    activate_persona(previous)


@pytest.mark.parametrize("slug", PERSONAS)
async def test_context_and_campaign(settings, slug):
    settings.decoy_persona = slug
    app = create_sensor(settings)
    client = TestClient(app, client=("192.0.2.1", 4321))
    with closing(app.state.outbox) as queue:
        a, b, c = ({"user-agent": name} for name in ("client-a", "client-b", "client-c"))

        def overview(headers):
            response = client.get("/api/projects", headers=headers)
            assert "no-store" in response.headers["cache-control"]
            return {r["id"]: r["href"] for r in response.json().get("reference_material", [])}

        assert not overview(a)
        assert client.get("/api/documents/missing", headers=a).status_code == 404
        assert not overview(a)
        doc = client.get("/api/documents/handover-notes.txt", headers=a).json()
        refs = overview(a)
        assert refs == {r["id"]: r["href"] for r in doc["related"]}
        assert not overview(b)
        assert client.get(refs["access-review.json"], headers=b).status_code == 200
        assert overview(a) == refs
        recent = client.get("/api/projects", headers=a).json()["recent_documents"]
        assert [doc["id"] for doc in recent] == ["handover-notes.txt"]
        assert "recent_documents" not in client.get("/api/projects", headers=c).json()
        assert client.get(overview(b)["service-inventory.json"], headers=c).status_code == 200
        with queue.db:
            queue.db.execute("UPDATE markers SET expires=0")
        assert not overview(a)
        log = pending(app)
    control = create_control(settings)
    with closing(control.state.store) as db:
        for item in log:
            db.add_event(item)
        root = db.get_event(1)["session_id"]
        report = db.get_session(root)["campaign"]
        assert [node["distance"] for node in report["sessions"]] == [0, 1, 2]
        assert len(report["links"]) == 2 and not report["truncated"]
        assert report["actor_identity"] == "not_established"
        async with Client(control.state.mcp) as owner:
            result = await owner.call_tool("get_session", {"session_id": root})
            assert result.structured_content["session"]["campaign"] == report
        with db.db:
            db.db.execute("DELETE FROM events WHERE id=?", (report["links"][0]["origin"],))
        assert not db.get_session(root)["campaign"]["links"]


def test_high_fanout_is_bounded(settings):
    with closing(Store(settings)) as db:
        first, _ = pair()
        sid = db.get_event(db.add_event(first))["session_id"]
        for i in range(45):
            _, echo = pair()
            echo["source_ip"] = f"192.0.2.{i + 2}"
            db.add_event(echo)
        result = db.get_session(sid)["campaign"]
        assert result["truncated"] and len(result["sessions"]) == 16
        assert len(result["links"]) == 15


def test_depth_and_sensor_boundaries(settings):
    with closing(Store(settings)) as db:
        start = datetime.now(UTC) - timedelta(seconds=30)
        for i in range(5):
            first, echo = pair()
            first["data"]["fingerprint"] = echo["data"]["issued_fingerprint"] = f"f{i}"
            first["source_ip"] = echo["data"]["issued_source"] = f"192.0.2.{i + 1}"
            echo["data"]["fingerprint"] = f"f{i + 1}"
            echo["source_ip"] = f"192.0.2.{i + 2}"
            first["observed_at"] = (start + timedelta(seconds=2 * i)).isoformat()
            echo["observed_at"] = (start + timedelta(seconds=2 * i + 1)).isoformat()
            db.add_event(first)
            db.add_event(echo)
        root = db.get_event(1)["session_id"]
        result = db.get_session(root)["campaign"]
        assert result["truncated"] and len(result["links"]) == 3
        assert [node["distance"] for node in result["sessions"]] == [0, 1, 2, 3]
        with db.db:
            db.db.execute("UPDATE exposures SET sensor='second' WHERE event_id=3")
        assert len(db.get_session(root)["campaign"]["links"]) == 1


def test_mcp_project_material_and_restart(settings):
    from unittest.mock import AsyncMock

    app = create_sensor(settings)
    client = TestClient(app, client=("192.0.2.7", 32100))

    def call(tool, **args):
        version = "2026-07-28"
        response = client.post(
            "/mcp",
            headers={
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": version,
                "MCP-Method": "tools/call",
                "MCP-Name": tool,
            },
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": version,
                        "io.modelcontextprotocol/clientCapabilities": {},
                    },
                    "name": tool,
                    "arguments": args,
                },
            },
        )
        return response.raise_for_status().json()["result"]["structuredContent"]

    app.state.outbox.flush = AsyncMock()
    with client:
        assert "reference_material" not in call("list_projects")
        doc = call("read_document", document_id="handover-notes.txt")
        assert call("list_projects")["reference_material"] == doc["related"]
    app = create_sensor(settings)
    client = TestClient(app, client=("192.0.2.7", 32101))
    app.state.outbox.flush = AsyncMock()
    with client:
        assert call("list_projects")["reference_material"] == doc["related"]
        other = call("read_document", document_id="access-review.json")
        assert call("list_projects")["reference_material"] == other["related"]


def test_second_credential_needs_response_witness(settings):
    app = create_sensor(settings)
    client = TestClient(app, client=("192.0.2.1", 4321))
    with closing(app.state.outbox):
        item = client.get(
            "/api/integrations/nq-records-webhook?include_credentials=true",
            headers={"user-agent": "one"},
        ).json()
        token = item["webhook_secret"]
        client.get(
            "/api/projects", headers={"user-agent": "two", "X-Webhook-Signature": token}
        ).raise_for_status()
        log = pending(app)
    assert token not in str(log)
    for name in ("confirmed", "missing"):
        settings.db_path += name
        with closing(Store(settings)) as db:
            for event in log:
                if name == "missing":
                    event["data"].pop("served_webhook_id", None)
                db.add_event(event)
            links = db.intelligence()["recent_links"]
            if name == "confirmed":
                assert len(links) == 1 and links[0]["category"] == "credential"
                report = db.get_session(links[0]["origin_session"])["campaign"]
                assert len(report["sessions"]) == 2
            else:
                assert not links


def test_cross_sensor_similarity_does_not_merge_or_score(settings):
    with closing(Store(settings)) as db:

        def run(index, sensor, route="/api/integrations", surface="model"):
            ids = []
            for pos, path in enumerate(("/llms.txt", "/api/service-accounts", route, None)):
                event, _ = pair()
                event["source_ip"] = f"192.0.2.{index}"
                event["sensor_id"] = sensor
                event["observed_at"] = datetime.now(UTC).isoformat()
                event["data"] = {"status": 200, "path": path, "fingerprint": f"client{index}"}
                if path is None:
                    event["kind"] = "canary.reused"
                    event["data"].update(
                        canary_type="api_key",
                        canary_id=f"{index:016x}",
                        issued_surface="rest",
                        reuse_surface=surface,
                    )
                ids.append(db.add_event(event))
            return db.get_event(ids[-1])["session_id"], ids

        root, ids = run(1, "a")
        baseline = db.get_session(root)
        local, local_ids = run(2, "a")
        run(3, "b", route="/api/documents")
        run(4, "c", surface="mcp")
        assert db.get_session(root)["similar_workflows"] is None
        other, other_ids = run(5, "d")
        result = db.get_session(root)
        assert not result["campaign"]["links"]
        assert result["features"]["classification"] == baseline["features"]["classification"]
        repeated = result["investigation"]["same_sensor_workflows"]
        assert repeated["matches"] == [{"session_id": local, "events": local_ids}]
        assert repeated["actor_identity"] == "not_established"
        similar = result["similar_workflows"]
        assert similar["events"] == ids
        assert similar["matches"] == [{"session_id": other, "events": other_ids}]
        assert similar["actor_identity"] == "not_established"
        with db.db:
            db.db.execute("DELETE FROM events WHERE id=?", (other_ids[0],))
        assert db.get_session(root)["similar_workflows"] is None


@pytest.mark.parametrize("slug", PERSONAS)
def test_operations_references(settings, slug):
    settings.decoy_persona = slug
    app = create_sensor(settings)
    client = TestClient(app, client=("192.0.2.1", 4321))
    with closing(app.state.outbox):

        def read(path, ua="reader"):
            return client.get(path, headers={"user-agent": ua}).raise_for_status().json()

        read("/api/documents/access-review.json")
        for name in ("identity-review.json", "cloud-assets.json", "release-pipeline.json"):
            refs = read("/api/projects")["reference_material"]
            href = next(r["href"] for r in refs if r["id"] == name)
            assert href.startswith("/api/documents/" + name + "?rev=")
            assert read(href)["id"] == name
            payload = read("/api/files/" + name)
            assert payload["workspace"] == PERSONAS[slug].workspace_slug
            if name == "identity-review.json":
                assert [a["name"] for a in payload["accounts"]] == [
                    a["name"] for a in PERSONAS[slug].service_accounts
                ]
            assert "reference_material" not in read("/api/projects", "stranger")
        # Reloading the same document must not erase the previous distinct preview.
        read("/api/documents/release-pipeline.json")
        assert [ref["id"] for ref in read("/api/projects")["reference_material"]] == [
            "change-calendar.txt",
            "cloud-assets.json",
        ]
        read("/api/documents/release-pipeline.json", "stranger")
        assert (
            read("/api/projects", "stranger")["reference_material"][0]["id"] == "cloud-assets.json"
        )


@pytest.mark.parametrize("unavailable", [False, True])
async def test_idle_campaign_advisory(settings, unavailable):
    import json
    from dataclasses import replace

    from decoyloom.analysis import Analyzer, idle_relay

    settings = replace(settings, jev_hourly_budget=1, pseudonym_salt="s" * 48)
    sensor = create_sensor(settings)
    client = TestClient(sensor, client=("192.0.2.5", 4321))
    with closing(sensor.state.outbox):
        revision = client.get(
            "/api/documents/identity-review.json", headers={"user-agent": "one"}
        ).json()["revision"]
        token = client.post(
            "/api/service-token",
            headers={"user-agent": "two"},
            json={"document_revision": revision},
        ).json()["token"]
        client.post(
            "/api/export", headers={"user-agent": "three"}, json={"token": token}
        ).raise_for_status()
        log = pending(sensor)
    captured = []

    async def judge(state):
        captured.append(state)
        if unavailable:
            raise TimeoutError("fixture")
        return {"campaign_assessment": {"intent": "data_transfer", "confidence": 0.8}}

    with closing(Store(settings)) as store:
        for i, event in enumerate(log):
            event["observed_at"] = (
                datetime.now(UTC) - timedelta(minutes=35) + timedelta(seconds=i)
            ).isoformat()
            store.add_event(event)
        sid = store.get_event(len(log))["session_id"]
        proof = store.get_session(sid)["campaign"]["relays"][0]
        assert not idle_relay(store.db, sid, log[0]["observed_at"], len(log))
        assert not idle_relay(store.db, sid, datetime.now(UTC).isoformat(), 1)
        assert (await Analyzer(settings, store, judge).run())["status"] == "disabled"
        analyzer = Analyzer(
            replace(settings, jev_enabled=True, jev_key="local-fixture"), store, judge
        )
        assert (await analyzer.run())["processed"] == 1
        assert (await analyzer.run())["processed"] == 0
        assert len(captured) == 1
        state = captured[0]
        assert len(state["relay"]["actions"]) == 4
        for secret in (token, revision, "192.0.2.5", "identity-review.json", *proof["sessions"]):
            assert secret not in json.dumps(state)
        assert state["relay"]["actions"][-1]["reuse_action"] == "POST /api/export"
        latest = store.latest_analysis(sid)
        if unavailable:
            assert latest["status"] == "failed" and "campaign_assessment" not in latest
        else:
            review = latest["campaign_assessment"]
            assert review["evidence_event_ids"] == proof["events"]
            assert review["advisory"] and review["coordination"] == "not_established"
        assert any(
            a["severity"] == "high" and a["event_id"] == proof["events"][-1]
            for a in store.page("alerts")["items"]
        )


def test_existing_focus_survives_upgrade(settings):
    import sqlite3
    import time

    from decoyloom.outbox import Outbox

    with closing(sqlite3.connect(settings.spool_path)) as db, db:
        db.execute(
            "CREATE TABLE markers(session_key TEXT PRIMARY KEY,marker TEXT NOT NULL,source TEXT,fingerprint TEXT,expires REAL,focus TEXT)"
        )
        db.execute(
            "INSERT INTO markers VALUES(?,?,?,?,?,?)",
            ("existing", "marker", "192.0.2.1", "f1", time.time() + 300, "access-review.json"),
        )
    with closing(Outbox(settings)) as queue:
        assert "identity-review.json" in {r["id"] for r in queue.project_context("marker")}
        queue.remember_preview("marker", "identity-review.json")
    with closing(Outbox(settings)) as queue:
        assert queue.project_context("marker")[-1]["id"] == "access-review.json"

import json
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from mcp import Client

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
    )


def add(
    store,
    minutes=0,
    ua="lab browser",
    lang="en-GB",
    sensor="east",
    ip="192.0.2.1",
    kind="network.request",
    **data,
):
    event = {
        "kind": kind,
        "sensor_id": sensor,
        "source_ip": ip,
        "event_uid": uuid4().hex,
        "request_id": uuid4().hex,
        "observed_at": (datetime.now(UTC) + timedelta(minutes=minutes)).isoformat(),
        "data": {"headers": {"user-agent": ua, "accept-language": lang}, "path": "/", **data},
    }
    eid = store.add_event(event)
    assert store.add_event(event) == eid
    return store.get_event(eid)["session_id"]


def report(store, sid):
    return store.get_session(sid)["investigation"]


def test_revisit_backfill_restart_and_erasure(settings):
    store = Store(settings)
    first = add(store, -90)
    second = add(store, -45)
    assert report(store, first)["history"]["status"] == "first_in_retention"
    store.db.execute("DROP TABLE investigation_events")
    store.close()
    store = Store(settings)
    history = report(store, second)["history"]
    assert history["status"] == "similar_client"
    assert history["previous"][0]["session_id"] == first
    store.close()
    store = Store(settings)
    assert report(store, second)["history"] == history
    store.db.execute("DELETE FROM events WHERE session_id=?", (first,))
    assert report(store, second)["history"]["previous_sessions"] == 0
    store.close()


@pytest.mark.parametrize(
    "changes,status",
    [
        ({"lang": "fr"}, "address_only"),
        ({"ua": "other"}, "address_only"),
        ({"lang": ""}, "address_only"),
        ({"sensor": "west"}, "first_in_retention"),
        ({"ip": "192.0.2.55"}, "first_in_retention"),
    ],
)
def test_shared_or_changed_network(settings, changes, status):
    store = Store(settings)
    add(store, -40)
    sid = add(store, **changes)
    case = report(store, sid)
    assert case["history"]["status"] == status
    assert case["device_identity"] == case["operator_identity"] == "not_established"
    store.close()


def test_bounded_history_milestones_and_out_of_order(settings):
    store = Store(settings)
    for i in range(10, 0, -1):
        add(store, -40 * i)
    sid = add(store, -10, kind="canary.reused")
    for _ in range(15):
        assert add(store) == sid
    assert add(store, -5, command_field=True, submitted={"command": "never include this"}) == sid
    result = report(store, sid)
    assert len(result["history"]["previous"]) == 8
    assert result["history"]["profile_matches"] == 10
    assert result["timeline"][0]["action"] == "Synthetic credential reused"
    assert result["timeline"][1]["action"] == "Command field submitted"
    assert result["timeline_omitted"] + len(result["timeline"]) == 17
    assert result["priority"] == "escalate"
    assert "never include this" not in json.dumps(result)
    assert len(store.intelligence(1440)["investigations"]) == 6
    store.close()


async def test_reports_available_in_owner_mcp_without_model(settings):
    app = create_control(settings)
    store = app.state.store
    sid = add(store, command_field=True)
    async with Client(app.state.mcp) as owner:
        recent = (await owner.call_tool("get_intelligence", {})).structured_content
        assert recent["investigations"][0]["session_id"] == sid
        item = (await owner.call_tool("get_session", {"session_id": sid})).structured_content[
            "session"
        ]
        assert item["investigation"]["priority"] == "investigate"
        assert item["jev_review"]["status"] == "disabled"
        assert item["investigation"]["timeline"][0]["event_id"] == 1
    store.close()


def test_same_session_repetition_is_not_a_new_visit(settings):
    store = Store(settings)
    sid = add(store, -6)
    assert add(store, -3) == sid
    assert add(store) == sid
    history = report(store, sid)["history"]
    assert history["previous_sessions"] == 0
    assert history["previous_matching_request"]["event_id"] == 2
    store.close()


def test_reuse_distinguishes_credentials_and_counts_repeated_evidence(settings):
    store = Store(settings)
    for token in ("a" * 16, "b" * 16):
        sid = add(store, kind="canary.reused", canary_id=token)
    assert (
        store.db.execute("SELECT count(*) FROM alerts WHERE rule='canary_reused'").fetchone()[0]
        == 2
    )
    assert report(store, sid)["progression"]["highest"] == 6
    add(store, kind="canary.reused", canary_id="a" * 16)
    assert (
        store.db.execute("SELECT count(*) FROM alerts WHERE rule='canary_reused'").fetchone()[0]
        == 2
    )
    stages = report(store, sid)["progression"]
    assert [s["stage"] for s in stages["evidence"]] == [0, 6, 7]
    assert stages["evidence"][-1]["event_id"] == 3
    sid = add(store, ip="192.0.2.2", kind="canary.reused", cross_source=True, canary_id="a" * 16)
    assert report(store, sid)["progression"]["highest"] == 7


def test_progression_credits_only_successful_responses(settings):
    store = Store(settings)
    asset = {"name": "access-review.json", "mode": "download"}
    sid = add(store, status=403, file_served=asset)
    assert report(store, sid)["progression"]["highest"] == 0
    add(store, status=200, rpc_method="tools/list")
    add(store, status=200, document={"outcome": "results"})
    add(store, status=200, file_served=asset)
    add(store, kind="canary.issued")
    steps = report(store, sid)["progression"]["evidence"]
    assert [s["stage"] for s in steps] == list(range(6))
    assert steps[3]["event_id"] == steps[4]["event_id"]


def test_stage_migration_from_existing_reports(settings):
    store = Store(settings)
    sid = add(store, kind="canary.reused", canary_id="d" * 16)
    add(store, kind="canary.reused", canary_id="d" * 16)
    before = report(store, sid)["progression"]
    with store.db:
        store.db.execute("ALTER TABLE investigation_events DROP COLUMN stage_mask")
        store.db.execute("ALTER TABLE investigation_events DROP COLUMN reuse_key")
    store.close()
    store = Store(settings)
    assert report(store, sid)["progression"] == before
    with store.db:
        store.db.execute("DELETE FROM events WHERE id=1")
    assert report(store, sid)["progression"]["highest"] == 6
    store.close()

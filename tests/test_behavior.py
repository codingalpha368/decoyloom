import json
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient
from mcp import Client

from agent_honeypot.behavior import document_evidence, summarize
from agent_honeypot.config import Settings
from agent_honeypot.control import create_control
from agent_honeypot.sensor import create_sensor


def step(number, outcome, **values):
    return {
        "id": number,
        "kind": "network.request",
        "data": {
            "path": "/mcp",
            "rpc_method": "tools/call",
            "document": {"outcome": outcome, **values},
        },
    }


def test_only_returned_items_count():
    missing = step(1, "missing")
    search = step(3, "results", ids=["handover-notes.txt"])
    item = step(4, "opened", id="handover-notes.txt", references=["access-review.json"])
    other = step(5, "opened", id="access-review.json")
    chatter = {"id": 2, "kind": "network.request", "data": {"path": "/mcp", "rpc_method": "ping"}}
    side = {"id": 6, "kind": "canary.followed", "data": {}}
    report = summarize([missing, chatter, search, item, side, other])
    assert report["sequences"] == [
        {"kind": "miss_search_open", "events": [1, 3, 4]},
        {"kind": "reference_open", "events": [4, 5]},
    ]
    assert report["distinct_documents"] == 2
    assert not summarize([missing, search, other])["sequences"]
    assert not summarize(
        [search, {"id": 7, "kind": "network.request", "data": {"path": "/"}}, item]
    )["sequences"]
    assert not summarize([item, item])["sequences"]


def test_repeated_missing_target_is_local_only():
    misses = [step(i, "missing") for i in range(12)]
    for event in misses:
        event["data"]["params"] = {"arguments": {"document_id": "nonexistent.txt"}}
    report = summarize(misses)
    assert report["counts"] == {"misses": 12, "same_target_miss": 11}
    assert report["more_sequences"] and len(report["sequences"]) == 8
    assert "nonexistent.txt" not in json.dumps(report)
    for event in misses:
        event["data"]["params"] = {"arguments": {"document_id": "[redacted]"}}
    assert summarize(misses)["counts"]["consecutive_misses"] == 11


@pytest.mark.parametrize("status,error", [(200, True), (500, False), (304, False)])
def test_failed_results_are_not_document_views(status, error):
    data = {
        "path": "/mcp",
        "status": status,
        "rpc_method": "tools/call",
        "tool_name": "read_document",
    }
    document_evidence(
        data, {"result": {"isError": error, "structuredContent": {"id": "access-review.json"}}}
    )
    assert "document" not in data


async def test_rest_observations_visible_on_management_mcp(tmp_path):
    settings = Settings(
        db_path=str(tmp_path / "events.db"),
        spool_path=str(tmp_path / "spool.db"),
        read_token="r" * 48,
        ingest_token="i" * 48,
        admin_token="a" * 48,
        decoy_latency_ms=0,
    )
    sensor = create_sensor(settings)
    sensor.state.outbox.flush = AsyncMock()
    with TestClient(sensor, client=("192.0.2.1", 5001)) as client:
        for _ in range(2):
            assert client.get("/api/documents/old.txt").status_code == 404
        page = client.get("/api/documents?query=handover-notes.txt").json()
        href = next(d["href"] for d in page["documents"] if d["id"] == "handover-notes.txt")
        assert client.get(href).status_code == 200
        assert client.get("/api/documents/procurement-register.csv").status_code == 200
        events = [
            json.loads(r[0]) for r in sensor.state.outbox.db.execute("SELECT payload FROM pending")
        ]
    control = create_control(settings)
    store = control.state.store
    try:
        for event in events:
            store.add_event(event)
        sid = store.get_event(1)["session_id"]
        async with Client(control.state.mcp) as owner:
            result = await owner.call_tool("get_session", {"session_id": sid})
            behavior = result.structured_content["session"]["document_behavior"]
            assert behavior["counts"] == {
                "misses": 2,
                "same_target_miss": 1,
                "miss_search_open": 1,
                "reference_open": 1,
            }
            assert behavior["distinct_documents"] == 2
            assert behavior["attachments"]["counts"] == {"rest_preview": 2}
            assert not behavior["window_truncated"]
            assert "old.txt" not in json.dumps(behavior)
        store.db.execute("DELETE FROM events WHERE id<=3")
        reduced = store.get_session(sid)["document_behavior"]
        assert reduced["counts"] == {"reference_open": 1}
    finally:
        store.close()


@pytest.mark.parametrize(
    "changes",
    [
        {"rpc_method": "tools/list"},
        {"tool_name": "export_project"},
        {"rpc_error": True},
        {"tool_error": True},
        {"status": 404},
    ],
)
def test_unrelated_or_failed_tool_does_not_count_as_recovery(changes):
    from agent_honeypot.sessions import classify_session

    data = {
        "http_method": "POST",
        "path": "/mcp",
        "rpc_method": "tools/call",
        "tool_name": "read_document",
        "status": 200,
    }
    events = [
        {"kind": "network.request", "data": {**data, "rpc_error": True}},
        {"kind": "network.request", "data": {**data, "query": "adjusted", **changes}},
    ]
    result = classify_session(events)
    assert "adaptive_error_retry" not in result["signals"]
    assert result["actor_type"] == "unclear"


def test_interaction_profile_filters_chatter_and_unknown_names():
    from agent_honeypot.behavior import interaction_profile

    rows = [
        step(1, "missing"),
        step(2, "results", ids=["change-calendar.txt"]),
        step(3, "opened", id="change-calendar.txt"),
    ]
    rows[0]["data"].update(tool_error=True, tool_name="private")
    rows[2]["data"].update(tool_name="read_document")
    rows.extend(
        [
            {"id": 4, "kind": "network.request", "data": {"path": "/mcp", "rpc_method": "ping"}},
            {"id": 5, "kind": "network.request", "data": {"path": "/", "status": 200}},
        ]
    )
    profile = interaction_profile(rows, summarize(rows))
    assert profile["application_requests"] == 4 and profile["failed_requests"] == 1
    assert profile["tool_attempts"] == {"read_document": 1}
    assert profile["recent_changes"] == [[3, 5]]
    assert profile["search_after_miss_then_open"] == 1
    assert "private" not in json.dumps(profile)

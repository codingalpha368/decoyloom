import json
import secrets
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from mcp import Client

from agent_honeypot.config import Settings
from agent_honeypot.control import create_control
from agent_honeypot.sensor import create_sensor, response_evidence
from agent_honeypot.store import Store
from agent_honeypot.telemetry import extract_markers

MARKER = "NQ-" + "A" * 24


@pytest.fixture
def settings(tmp_path):
    return Settings(
        db_path=str(tmp_path / "events.db"),
        spool_path=str(tmp_path / "queue.db"),
        ingest_token="i" * 48,
        read_token="r" * 48,
        admin_token="a" * 48,
        decoy_latency_ms=0,
    )


async def test_real_sensor_to_owner(settings):
    sensor = create_sensor(settings)
    client = TestClient(sensor, client=("192.0.2.1", 1001))
    first = {"user-agent": "one"}
    other = {"user-agent": "two"}
    doc = client.get("/api/documents/handover-notes.txt", headers=first).json()
    assert len(doc["revision"]) == 27
    issued = client.post("/api/service-token", headers=first, json={}).json()
    assert (
        client.post("/api/export", headers=other, json={"token": issued["token"]}).status_code
        == 200
    )
    assert client.get(doc["href"], headers=other).status_code == 200
    log = [
        json.loads(row[0]) for row in sensor.state.outbox.db.execute("select payload from pending")
    ]
    assert issued["token"] not in json.dumps(log)
    sensor.state.outbox.close()
    control = create_control(settings)
    db = control.state.store
    for event in log:
        db.add_event(event)
        db.add_event(event)
    async with Client(control.state.mcp) as owner:
        result = await owner.call_tool("get_intelligence", {})
        links = result.structured_content["recent_links"]
        assert [x["category"] for x in links] == ["revision", "credential"]
        for link in links:
            assert not link["different_address"]
            assert link["origin_session"] != link["echo_session"]
            assert db.get_event(link["origin"])["kind"] == "network.request"
            for sid in (link["origin_session"], link["echo_session"]):
                session = await owner.call_tool("get_session", {"session_id": sid})
                assert session.structured_content["session"]["evidence_links"]["items"] == links
                if link["category"] == "credential" and sid == link["echo_session"]:
                    assert (
                        session.structured_content["session"]["investigation"]["progression"][
                            "highest"
                        ]
                        == 7
                    )
    db.close()


def pair():
    now = datetime.now(UTC)
    source = "192.0.2.1"

    def event(kind, ip, stamp, data):
        return {
            "source_ip": ip,
            "observed_at": stamp.isoformat(),
            "request_id": secrets.token_hex(8),
            "sensor_id": "alpha",
            "kind": kind,
            "event_uid": secrets.token_hex(12),
            "data": data,
        }

    return (
        event(
            "network.request",
            source,
            now - timedelta(seconds=5),
            {"status": 200, "served_revision": MARKER, "fingerprint": "f1"},
        ),
        event(
            "canary.followed",
            "192.0.2.2",
            now,
            {
                "issued_source": source,
                "issued_fingerprint": "f1",
                "marker": MARKER,
                "fingerprint": "f2",
            },
        ),
    )


@pytest.mark.parametrize(
    "reason",
    [
        "status",
        "expired",
        "earlier",
        "same",
        "sensor",
        "source",
        "fingerprint",
        "request",
        "marker",
        "legacy",
        "rpc_error",
    ],
)
def test_negative_controls(settings, reason):
    db = Store(settings)
    first, echo = pair()
    if reason == "status":
        first["data"]["status"] = 304
    if reason == "rpc_error":
        first["data"]["rpc_error"] = True
    if reason == "expired":
        first["observed_at"] = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
    if reason == "earlier":
        echo["observed_at"] = (datetime.now(UTC) - timedelta(seconds=30)).isoformat()
    if reason == "same":
        echo["source_ip"] = first["source_ip"]
        echo["data"]["fingerprint"] = "f1"
    if reason == "sensor":
        echo["sensor_id"] = "beta"
    if reason == "source":
        echo["data"]["issued_source"] = "192.0.2.9"
    if reason == "fingerprint":
        echo["data"]["issued_fingerprint"] = "other"
    if reason == "request":
        echo["request_id"] = first["request_id"]
    if reason == "marker":
        echo["data"]["marker"] = "NQ-" + "B" * 24
    if reason == "legacy":
        first["data"]["served_revision"] = echo["data"]["marker"] = "NQ-ABCD1234"
    db.add_event(first)
    db.add_event(echo)
    assert db.intelligence()["recent_links"] == []
    db.close()


def test_bounds_duplicate_and_retention(settings):
    db = Store(settings)
    first, echo = pair()
    event_id = db.add_event(first)
    for _ in range(22):
        echo["request_id"] = secrets.token_hex(8)
        for _ in range(2):
            echo["event_uid"] = secrets.token_hex(16)
            db.add_event(echo)
    assert db.db.execute("select count(*) from evidence_links").fetchone()[0] == 22
    assert len(db.intelligence()["recent_links"]) == 5
    sid = db.get_event(event_id)["session_id"]
    links = db.get_session(sid)["evidence_links"]
    assert (
        links["has_more"] and len(links["items"]) == 20 and links["items"][0]["different_address"]
    )
    db.db.execute("delete from events where id=?", (event_id,))
    assert db.intelligence()["recent_links"] == []
    assert db.db.execute("select count(*) from exposures").fetchone()[0] == 0
    db.close()


def test_mcp_response_proof():
    assert extract_markers(MARKER + " NQ-ABCDEF12") == {MARKER, "NQ-ABCDEF12"}
    assert not extract_markers(MARKER + "FF")
    for status, error, expected in [(200, True, False), (400, False, False), (200, False, True)]:
        data = {"path": "/mcp", "tool_name": "read_document", "status": status}
        response_evidence(
            data, {"result": {"isError": error, "structuredContent": {"revision": MARKER}}}, MARKER
        )
        assert ("served_revision" in data) == expected


@pytest.mark.parametrize(
    "suffix,matched", [("", True), ("&rev=duplicate", False), ("&more=1", False)]
)
def test_related_preview_across_sessions(settings, suffix, matched):
    sensor = create_sensor(settings)
    client = TestClient(sensor, client=("192.0.2.1", 1001))
    first = client.get("/api/documents/records-index.csv", headers={"user-agent": "one"}).json()
    href = first["related"][0]["href"]
    assert client.get(href + suffix, headers={"user-agent": "two"}).status_code == 200
    log = [
        json.loads(row[0]) for row in sensor.state.outbox.db.execute("select payload from pending")
    ]
    sensor.state.outbox.close()
    db = Store(settings)
    try:
        for event in log:
            db.add_event(event)
        link = db.intelligence()["recent_links"][0]
        if matched:
            assert link["related_preview"] == {
                "source": "records-index.csv",
                "target": "distribution-review.json",
                "event": 2,
            }
            for key in ("origin_session", "echo_session"):
                assert db.get_session(link[key])["evidence_links"]["items"] == [link]
            with db.db:
                db.db.execute("DELETE FROM events WHERE id=2")
            assert "related_preview" not in db.intelligence()["recent_links"][0]
        else:
            assert "related_preview" not in link
    finally:
        db.close()

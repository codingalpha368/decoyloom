import ipaddress
import json
import sqlite3
import time
from datetime import UTC, datetime

import pytest
from test_local_console import console, script

lab = script("extreme_lab")
device = ipaddress.IPv4Interface("192.168.10.2/24")
key = b"k" * 32
mac = "02:03:04:05:06:07"
client = "192.168.10.9"


def event(i, now, ip=client):
    return {
        "id": i,
        "event_uid": str(i),
        "source_ip": ip,
        "session_id": f"{i:016x}",
        "kind": "network.request",
        "sensor_id": "test",
        "observed_at": datetime.fromtimestamp(now, UTC).isoformat(),
    }


def neighbor(ip=client, address=mac, state="REACHABLE"):
    return {"dst": ip, "lladdr": address, "state": [state]}


@pytest.mark.parametrize(
    "entries,gateways",
    [
        ([], set()),
        ([neighbor()], {client}),
        ([neighbor(state="STALE")], set()),
        ([neighbor(), neighbor("192.168.10.10")], set()),
        ([neighbor(address="01:00:00:00:00:01")], set()),
        ([neighbor(), neighbor()], set()),
    ],
)
def test_fail_closed(entries, gateways):
    assert lab.identify(client, entries, gateways, key, "scope")[1] is None


def test_local_match_restart_cross_address_and_expiry(tmp_path):
    p = tmp_path / "local.db"
    now = time.time() - 1
    db = sqlite3.connect(p)
    db.executescript(lab.SCHEMA)
    for i, ip in enumerate([client, "192.168.10.10"], 1):
        row = event(i, now - 3 + i, ip)
        lab.observe(
            db, [row], device, "test0", "test", key, now, lambda *_, ip=ip: ([neighbor(ip)], set())
        )
    lab.maintain(db, now, "active")
    db.commit()
    db.close()
    report = console.lab_evidence(p, [row])
    assert report["state"] == "active"
    detail = report["events"][0]
    assert detail["earlier"][0]["session"] == event(1, now)["session_id"]
    assert detail["locally_administered"]
    assert mac not in json.dumps(report)
    assert mac.encode() not in p.read_bytes() and client.encode() not in p.read_bytes()
    assert not console.lab_evidence(p, [row | {"event_uid": "different"}])["events"]
    with sqlite3.connect(p) as db:
        lab.maintain(db, now + lab.LIFETIME + 1, "active")
    assert not console.lab_evidence(p, [row])["events"]


def test_ignored_traffic_never_looks_up_neighbors():
    now = 1_700_000_000
    ignored = [
        event(1, now - 50),
        event(2, now, "127.0.0.1"),
        event(3, now, "192.168.10.2"),
        event(4, now, "192.168.11.3"),
        event(5, now) | {"sensor_id": "other"},
    ]
    lab.observe(
        None,
        ignored,
        device,
        "test0",
        "test",
        key,
        now,
        lambda *_: pytest.fail("unexpected lookup"),
    )


@pytest.mark.parametrize("changed", [False, True])
def test_kernel_confirmation(changed):
    now = 1_700_000_000
    db = sqlite3.connect(":memory:")
    db.executescript(lab.SCHEMA)
    retries = {}
    lab.observe(
        db,
        [event(1, now)],
        device,
        "test0",
        "test",
        key,
        now,
        lambda *_: ([neighbor(state="DELAY")], set()),
        retries,
    )
    assert retries and not db.execute("SELECT tag FROM sightings").fetchone()[0]
    lab.observe(
        db,
        [],
        device,
        "test0",
        "test",
        key,
        now + 6,
        lambda *_: ([neighbor(address="02:22:22:22:22:22" if changed else mac)], set()),
        retries,
    )
    assert not retries
    assert bool(db.execute("SELECT tag FROM sightings").fetchone()[0]) != changed
    db.close()


def test_device_report_scopes_history_and_issue(tmp_path):
    import asyncio

    p = tmp_path / "observer.db"
    now = time.time() - 3
    rows = [
        event(i, now - i) | {"request_id": str(i), "data": {"path": "/doc?secret=hidden"}}
        for i in range(1, 5)
    ]
    with sqlite3.connect(p) as db:
        db.executescript(lab.SCHEMA)
        for i, row in enumerate(rows):
            db.execute(
                "INSERT INTO sightings VALUES (?,?,?,?,?,?,?)",
                (
                    row["event_uid"],
                    row["id"],
                    row["session_id"],
                    now - (1800 if i == 2 else i),
                    "reachable",
                    "0123456789ab" + ("other" if i == 3 else "private"),
                    0,
                ),
            )

    async def get(tool, session_id, **kwargs):
        assert session_id == rows[1]["session_id"]
        if tool == "get_session":
            return {"session": {"jev_review": {"status": "complete", "actor_hypothesis": "human"}}}
        reuse = rows[1] | {"id": 10, "event_uid": "side", "kind": "canary.reused", "data": {}}
        return {"items": [rows[1], reuse, reuse | {"id": 11, "request_id": "other"}]}

    report = asyncio.run(console.incident_report(p, {"items": rows[:1]}, {}, get))
    assert len(report["history"]) == 3
    assert {e["id"] for e in report["timeline"]} == {1, 2, 10}
    assert report["reviews"][1]["actor_hypothesis"] == "human"
    assert report["issue"]["request_data"]["severity"] == "HIGH"
    assert report["alias"] not in json.dumps(report["issue"])
    assert "hidden" not in json.dumps(report)
    assert console.profile_window(p, [rows[0], rows[3]]) is None
    assert console.profile_window(p, [rows[0] | {"event_uid": "wrong"}]) is None


def test_script_pattern_requires_tag_name_and_order_without_suppressing_alert():
    from agent_honeypot.sessions import classify_session, matches_exercise

    tag = "lab-device-aabbcc112233"
    requests = []
    for i, method in enumerate(["server/discover", "tools/list"] + ["tools/call"] * 3):
        data = {"rpc_method": method, "headers": {"user-agent": tag}, "path": "/mcp"}
        if not i:
            data["mcp_initialize"] = {"client_name": tag}
        if i >= 2:
            data["tool_name"] = ["read_document", "issue_export_credential", "export_project"][
                i - 2
            ]
        requests.append(event(i, 100 + i) | {"request_id": str(i), "data": data})
    requests.append(requests[-1] | {"kind": "canary.reused", "data": {}})
    result = classify_session(requests)
    assert result["actor_type"] == "unclear"
    assert "scripted_exercise_pattern" in result["signals"]
    assert result["escalation"] == "escalate"
    assert not matches_exercise(requests[:3] + [requests[4], requests[3]])
    requests[0]["data"]["mcp_initialize"]["client_name"] = "different"
    assert not matches_exercise(requests)


@pytest.mark.parametrize(
    "role,tool",
    [("", "read_document"), ("-review", "issue_export_credential"), ("-export", "export_project")],
)
def test_relay_role_requires_matching_tool_and_client(role, tool):
    from agent_honeypot.sessions import classify_session, matches_exercise

    tag = "lab-device-aabbcc112233" + role
    rows = []
    for n, method in enumerate(["server/discover", "tools/list", "tools/call"]):
        data = {
            "path": "/mcp",
            "rpc_method": method,
            "headers": {"user-agent": tag},
            "mcp_initialize": {"client_name": tag},
        }
        if n == 2:
            data["tool_name"] = tool
        rows.append(event(n, 100 + n) | {"request_id": str(n), "data": data})
    rows.append(rows[-1] | {"kind": "canary.followed", "data": {}})
    result = classify_session(rows)
    assert matches_exercise(rows) and result["actor_type"] == "unclear"
    assert "scripted_exercise_pattern" in result["signals"]
    rows[2]["data"]["tool_name"] = "search_documents"
    assert not matches_exercise(rows)
    rows[2]["data"]["tool_name"] = tool
    rows[0]["data"]["mcp_initialize"]["client_name"] = "unknown"
    assert not matches_exercise(rows)


def test_group_export_excludes_private_material_and_expired_rows(tmp_path):
    db = sqlite3.connect(":memory:")
    db.executescript(lab.SCHEMA)
    for i, stamp, state in [
        (1, 10, "reachable"),
        (2, 99995, "reachable"),
        (3, 99996, "ambiguous"),
        (4, 99997, "reachable"),
    ]:
        db.execute(
            "INSERT INTO sightings VALUES(?,?,?,?,?,?,?)",
            (f"event{i}", i, "session", stamp, state, "private-network-tag", 0),
        )
    tmp_path.chmod(0o700)
    lab.publish(db, tmp_path, "test", 100000)
    out = tmp_path / "groups.json"
    assert out.stat().st_mode & 0o077 == 0
    assert json.loads(out.read_text()) == {
        "sensor": "test",
        "groups": [[[4, "event4"], [2, "event2"]]],
    }
    tmp_path.chmod(0o755)
    with pytest.raises(ValueError):
        lab.publish(db, tmp_path, "test", 100000)

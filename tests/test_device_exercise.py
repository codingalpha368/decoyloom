"""Portable visitor exercises use fixed ports with an exact decoy surface."""

import importlib.util
import json
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location(
    "device_exercise", Path(__file__).parents[1] / "scripts/device_exercise.py"
)
device = importlib.util.module_from_spec(spec)
spec.loader.exec_module(device)


def install(monkeypatch, *, malicious=False, extra_tool=False, lan=False, local=False):
    calls = []
    revision = "NQ-" + "A" * 24

    class Connection:
        def __init__(self, host, port, timeout):
            assert host == ("192.168.11.9" if lan else "127.0.0.1") and timeout == 10
            self.port = port

        def request(self, method, path, body, headers):
            calls.append((self.port, method, path))
            assert headers["Host"] == (
                "192.168.11.9:8080" if lan else "127.0.0.1:8080" if local else "127.0.0.1:18080"
            )
            assert "Authorization" not in headers
            self.data = json.loads(body) if body else {}

        def getresponse(self):
            return self

        status = 200

        def read(self, limit):
            assert limit == 1048577
            tool_names = sorted(device.TOOLS) + (["get_session"] if extra_tool else [])
            return json.dumps(
                [
                    {"documents": [{"id": device.FILE}]},
                    {
                        "revision": revision,
                        "attachment": {
                            "href": "https://example.invalid/"
                            if malicious
                            else "/api/files/" + device.FILE + "?rev=" + revision
                        },
                    },
                    {"review": "2026-Q4"},
                    {"id": 1, "result": {}},
                    {"id": 2, "result": {"tools": [{"name": t} for t in tool_names]}},
                    {"id": 3, "result": {"structuredContent": {"id": device.FILE}}},
                ][len(calls) - 1]
            ).encode()

        def close(self):
            pass

    monkeypatch.setattr(device.http.client, "HTTPConnection", Connection)
    return calls


@pytest.mark.parametrize("tunnel,port", [(True, 18081), (False, 18080)])
def test_fixed_destination(monkeypatch, tunnel, port):
    calls = install(monkeypatch)
    assert device.exercise("lab-device-test", tunnel)["decoy_tools"] == 8
    assert [(p, m) for p, m, path in calls] == [(port, "GET")] * 3 + [(port, "POST")] * 3
    assert all(path == "/mcp" for _, _, path in calls[3:])


def test_refuse_foreign_link(monkeypatch):
    calls = install(monkeypatch, malicious=True)
    with pytest.raises(RuntimeError, match="attachment path"):
        device.exercise("lab-device-test")
    assert len(calls) == 2


def test_stop_on_management_tool(monkeypatch):
    calls = install(monkeypatch, extra_tool=True)
    with pytest.raises(RuntimeError, match="tool list"):
        device.exercise("lab-device-test")
    assert len(calls) == 5


def test_private_lan(monkeypatch):
    calls = install(monkeypatch, lan=True)
    device.exercise("lab-device-test", lan="192.168.11.9")
    assert [p for p, _, _ in calls] == [8080] * 6


@pytest.mark.parametrize(
    "target",
    ["https://example.invalid", "8.8.8.8", "169.254.169.254", "::1", "10.0.0.1:8081", "127.0.0.1"],
)
def test_refuse_non_lan_target(monkeypatch, target):
    calls = install(monkeypatch)
    with pytest.raises(ValueError):
        device.exercise("lab-device-test", lan=target)
    assert not calls


@pytest.mark.parametrize("scenario", device.SCENARIOS)
@pytest.mark.parametrize("slug", ["north-quay", "helios-grid", "marlow-freight"])
def test_scenarios_on_real_sensor(scenario, tmp_path, monkeypatch, slug):
    from decoyloom.personas import PERSONAS

    persona = PERSONAS[slug]
    from unittest.mock import AsyncMock

    from fastapi.testclient import TestClient

    from decoyloom.config import Settings
    from decoyloom.sensor import create_sensor

    app = create_sensor(
        Settings(
            decoy_persona=slug,
            decoy_org_name="Cedar Bay",
            decoy_latency_ms=0,
            decoy_latency_jitter_ms=0,
            spool_path=str(tmp_path / "lab.db"),
            ingress_token="i" * 48,
            ingest_token="j" * 48,
        )
    )
    app.state.outbox.flush = AsyncMock()
    with TestClient(app, client=("192.0.2.1", 12345)) as c:

        class Connection:
            def __init__(self, host, port, timeout):
                assert host == "127.0.0.1" and port == 18080

            def request(self, method, path, body, headers):
                self.response = c.request(method, path, content=body, headers=headers)
                self.status = self.response.status_code

            def getresponse(self):
                return self

            def read(self, limit):
                return self.response.content[:limit]

            def close(self):
                pass

        monkeypatch.setattr(device.http.client, "HTTPConnection", Connection)
        result = device.exercise("lab-device-check", scenario=scenario)
        assert persona.token_prefix not in json.dumps(result)
        kinds = [
            json.loads(row[0])["kind"]
            for row in app.state.outbox.db.execute("SELECT payload FROM pending")
        ]
        assert kinds.count("network.request") == result["rest_requests"] + result["mcp_requests"]
        if scenario == "handoff":
            assert kinds.count("canary.followed") == 2
            assert result["rest_requests"] == 3 and result["mcp_requests"] == 0
            assert persona.marker_prefix not in json.dumps(result)
        assert ("canary.issued" in kinds) == (scenario in ("credential", "incident", "relay"))
        assert ("canary.reused" in kinds) == (scenario in ("incident", "relay"))

        if scenario == "relay":
            from contextlib import closing

            from decoyloom.store import Store
            from decoyloom.views import project

            with closing(Store(Settings(db_path=str(tmp_path / "events.db")))) as store:
                for row in app.state.outbox.db.execute("SELECT payload FROM pending ORDER BY id"):
                    store.add_event(json.loads(row[0]))
                sid = store.get_event(1)["session_id"]
                graph = project(store, "campaign-graph", sid)
                assert len(graph["relays"]) == 1, graph
                relay = graph["relays"][0]
                assert len(set(relay["sessions"])) == 3
                assert [store.get_event(i)["kind"] for i in relay["events"]] == [
                    "network.request",
                    "canary.followed",
                    "network.request",
                    "canary.reused",
                ]
                assert persona.marker_prefix not in json.dumps(graph)
                assert persona.token_prefix not in json.dumps(graph)
                assert result["simulated_clients"] == 3 and result["mcp_requests"] == 9
                for other in relay["sessions"][1:]:
                    assert project(store, "campaign-graph", other)["relays"] == [relay]
                # Session continuity alone must never establish this link.
                store.db.execute(
                    "UPDATE events SET request_id='unrelated' WHERE id=?", (relay["events"][1],)
                )
                assert not project(store, "campaign-graph", sid)["relays"]


def test_relay_rejects_unknown_file(monkeypatch):
    calls = install(monkeypatch)
    with pytest.raises(ValueError):
        device.exercise("lab-device-check", scenario="relay", relay_file="../other")
    assert not calls


def test_wizard_loopback(monkeypatch):
    calls = install(monkeypatch, local=True)
    device.exercise("wizard", local=True)
    assert {row[0] for row in calls} == {8080}
    with pytest.raises(ValueError):
        device.exercise("wizard", local=True, tunnel=True)

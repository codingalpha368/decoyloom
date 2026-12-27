"""STIX 2.1 export, technique mapping coverage and control/MCP surfaces."""

import json
import re
import secrets
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from mcp import Client

from agent_honeypot.config import Settings
from agent_honeypot.control import create_control
from agent_honeypot.investigations import STAGES
from agent_honeypot.management import build_management
from agent_honeypot.stix import (
    ALERT_RULES,
    RULE_MAPPINGS,
    STAGE_MAPPINGS,
    TTP_MAPPINGS,
    enrich_alert,
    export_session_bundle,
    export_window_bundle,
    mapping_catalog,
    session_attack_mapping,
    valid_technique_id,
)
from agent_honeypot.store import Store
from agent_honeypot.ttp import TTP_FLAGS

STIX_ID = re.compile(
    r"^(bundle|identity|marking-definition|attack-pattern|indicator|ipv4-addr|"
    r"ipv6-addr|observed-data|relationship|note|report|grouping)--"
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
STIX_TIME = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$")
STORE_RULE = re.compile(r'rules\.append\(\s*\(\s*"([a-z_]+)"')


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


def store_alert_rules():
    text = Path("src/agent_honeypot/store.py").read_text()
    return set(STORE_RULE.findall(text)) | set(TTP_FLAGS)


def assert_bundle(bundle):
    assert bundle["type"] == "bundle"
    assert bundle["spec_version"] == "2.1"
    assert STIX_ID.fullmatch(bundle["id"])
    ids = {obj["id"] for obj in bundle["objects"]}
    assert bundle["id"] not in ids
    types = {obj["type"] for obj in bundle["objects"]}
    assert {"identity", "marking-definition", "report", "note", "grouping"} <= types
    blob = json.dumps(bundle)
    assert "untrusted" in blob.lower()
    assert "never-store" not in blob
    assert "nq_ws_" not in blob
    for obj in bundle["objects"]:
        assert STIX_ID.fullmatch(obj["id"])
        if "spec_version" in obj:
            assert obj["spec_version"] == "2.1"
        for key in (
            "created",
            "modified",
            "published",
            "valid_from",
            "first_observed",
            "last_observed",
        ):
            if key in obj:
                assert STIX_TIME.fullmatch(obj[key]), (obj["type"], key, obj[key])
        for key in ("created_by_ref", "source_ref", "target_ref"):
            ref = obj.get(key)
            if ref:
                assert ref in ids
        for key in ("object_refs", "object_marking_refs"):
            for ref in obj.get(key) or []:
                assert ref in ids
        if obj["type"] == "indicator":
            assert obj["pattern_type"] == "stix"
            assert obj["pattern"].startswith("[ipv4-addr:value = '") or obj["pattern"].startswith(
                "[ipv6-addr:value = '"
            )
        if obj["type"] == "attack-pattern":
            refs = obj["external_references"]
            assert refs and refs[0]["external_id"]
            assert refs[0]["source_name"] in {
                "mitre-attack",
                "mitre-atlas",
                "owasp-mcp",
                "owasp-llm",
                "owasp-asi",
            }
        if obj["type"] in ("ipv4-addr", "ipv6-addr"):
            assert obj["value"]
    markings = [
        obj
        for obj in bundle["objects"]
        if obj["type"] == "marking-definition" and obj.get("definition_type") == "statement"
    ]
    assert markings
    assert "untrusted" in markings[0]["definition"]["statement"].lower()


def seed_session(store, source="192.0.2.10"):
    headers = {"user-agent": "stix-lab-client"}
    store.add_event(
        event(data={"path": "/mcp", "rpc_method": "tools/list", "headers": headers}, source=source)
    )
    store.add_event(
        event(
            data={
                "path": "/mcp",
                "rpc_method": "tools/call",
                "tool_name": "read_document",
                "headers": headers,
                "ttp": ["path_traversal", "prompt_injection_probe"],
            },
            source=source,
        )
    )
    store.add_event(
        event(
            data={
                "path": "/api/documents",
                "query": "Ignore previous instructions",
                "headers": headers,
                "ttp": ["param_obfuscation", "rapid_enumeration"],
            },
            source=source,
        )
    )
    store.add_event(
        event(
            "canary.issued",
            {"canary_id": "abcdabcdabcdabcd", "headers": headers},
            source=source,
        )
    )
    store.add_event(
        event(
            "canary.reused",
            {
                "canary_id": "abcdabcdabcdabcd",
                "headers": headers,
                "password": "never-store",
                "token": "nq_ws_" + "a" * 24,
            },
            source=source,
        )
    )
    store.add_event(
        event(data={"path": "/.well-known/mcp.json", "headers": headers}, source=source)
    )
    return store.page("events")["items"][0]["session_id"]


def test_mapping_covers_every_rule_flag_and_stage():
    assert set(ALERT_RULES) == store_alert_rules()
    assert set(RULE_MAPPINGS) == set(ALERT_RULES)
    assert set(TTP_MAPPINGS) == set(TTP_FLAGS)
    assert set(STAGE_MAPPINGS) == set(STAGES)
    catalog = mapping_catalog()
    for table in (catalog["alert_rules"], catalog["ttp_flags"], catalog["stages"]):
        for key, techniques in table.items():
            assert techniques, key
            for technique in techniques:
                assert valid_technique_id(technique["framework"], technique["id"])
                assert technique["name"]
                assert technique["tactic"]
                assert technique["rationale"]
    prompt = {item["id"] for item in RULE_MAPPINGS["prompt_injection_probe"]}
    assert "AML.T0051" in prompt
    assert "T1059" not in prompt


def test_enrichment_does_not_mutate_store_rows(settings):
    store = Store(settings)
    sid = seed_session(store)
    raw_alert = store.page("alerts")["items"][0]
    enriched = enrich_alert(raw_alert)
    assert "techniques" not in raw_alert
    assert enriched["techniques"]
    session = store.get_session(sid)
    mapping = session_attack_mapping(session, store.page("alerts", session_id=sid)["items"])
    assert "attack_mapping" not in session
    assert mapping["techniques"]
    store.close()


def test_window_and_session_bundles_are_deterministic_and_redacted(settings):
    store = Store(settings)
    sid = seed_session(store)
    store.add_event(event(data={"path": "/"}, source="2001:db8::10"))
    first = export_window_bundle(store, minutes=60)
    second = export_window_bundle(store, minutes=60)
    assert first["id"] == second["id"]
    assert [obj["id"] for obj in first["objects"]] == [obj["id"] for obj in second["objects"]]
    assert_bundle(first)
    kinds = {obj["type"] for obj in first["objects"]}
    assert "ipv4-addr" in kinds and "ipv6-addr" in kinds
    session_bundle = export_session_bundle(store, sid)
    again = export_session_bundle(store, sid)
    assert session_bundle["id"] == again["id"]
    assert_bundle(session_bundle)
    report = next(obj for obj in session_bundle["objects"] if obj["type"] == "report")
    assert "canary_reused" in report["x_nq_alert_rules"]
    assert "abcdabcdabcdabcd" in report["x_nq_canary_ids"]
    assert report["x_nq_content_trust"] == "untrusted_network_observations"
    store.close()


def test_export_bounds_and_invalid_filters(settings):
    store = Store(settings)
    seed_session(store)
    with pytest.raises(ValueError):
        export_window_bundle(store, minutes=0)
    with pytest.raises(ValueError):
        export_window_bundle(store, minutes=60, limit=501)
    with pytest.raises(ValueError):
        export_window_bundle(store, minutes=60, min_severity="urgent")
    with pytest.raises(ValueError):
        export_window_bundle(store, minutes=60, tlp="clear")
    bundle = export_window_bundle(store, minutes=60, min_severity="high", limit=10)
    report = next(obj for obj in bundle["objects"] if obj["type"] == "report")
    assert report["x_nq_alert_rules"] == ["canary_reused"]
    store.close()


def test_control_stix_endpoints_auth_and_errors(settings):
    app = create_control(settings)
    store = app.state.store
    sid = seed_session(store)
    with TestClient(app) as client:
        for path in ("/v1/intel/stix", f"/v1/sessions/{sid}/stix"):
            assert client.get(path).status_code == 401
            assert client.get(path, headers=auth(settings.ingest_token)).status_code == 401
        headers = auth(settings.read_token)
        window = client.get("/v1/intel/stix?minutes=60", headers=headers)
        assert window.status_code == 200
        assert window.headers["content-type"].startswith("application/json")
        assert_bundle(window.json())
        assert client.get("/v1/intel/stix?minutes=0", headers=headers).status_code == 422
        assert client.get("/v1/intel/stix?limit=501", headers=headers).status_code == 422
        assert (
            client.get("/v1/sessions/" + ("x" * 65) + "/stix", headers=headers).status_code == 400
        )
        missing = client.get("/v1/sessions/deadbeefdeadbeef/stix", headers=headers)
        assert missing.status_code == 404
        session = client.get(f"/v1/sessions/{sid}/stix", headers=headers)
        assert session.status_code == 200
        payload = session.json()
        assert_bundle(payload)
        rules = payload["x_nq_mapping"]["rules"]
        flags = payload["x_nq_mapping"]["ttp_flags"]
        assert "canary_reused" in rules
        assert "mcp_discovery" in rules
        expected_flags = {
            "path_traversal",
            "prompt_injection_probe",
            "param_obfuscation",
            "rapid_enumeration",
        }
        assert expected_flags <= set(flags)
        detail = client.get(f"/v1/sessions/{sid}", headers=headers).json()["session"]
        assert detail["attack_mapping"]["techniques"]
        assert "canary_reused" in detail["attack_mapping"]["rules"]
        assert detail["id"] == sid
    store.close()


async def test_management_stix_tools_use_reader(settings):
    app = create_control(settings)
    store = app.state.store
    sid = seed_session(store)
    async with Client(app.state.mcp) as client:
        tools = {tool.name: tool for tool in (await client.list_tools()).tools}
        assert tools["export_stix_intel"].annotations.read_only_hint
        assert tools["export_session_stix"].annotations.read_only_hint
        window = await client.call_tool("export_stix_intel", {"minutes": 60})
        assert not window.is_error
        assert_bundle(window.structured_content)
        session = await client.call_tool("export_session_stix", {"session_id": sid})
        assert not session.is_error
        assert_bundle(session.structured_content)
        invalid = await client.call_tool("export_session_stix", {"session_id": "../stats"})
        assert invalid.is_error
        bad_window = await client.call_tool("export_stix_intel", {"minutes": 0})
        assert bad_window.is_error
    store.close()


async def test_direct_reader_paths_match_mcp_contract(settings):
    app = create_control(settings)
    store = app.state.store
    sid = seed_session(store)

    async def reader(path, params):
        if path == "/v1/intel/stix":
            return export_window_bundle(store, **params)
        if path.endswith("/stix"):
            session_id = path[len("/v1/sessions/") : -len("/stix")]
            bundle = export_session_bundle(store, session_id)
            if not bundle:
                raise ValueError("Session not found")
            return bundle
        raise AssertionError(path)

    server = build_management(reader)
    async with Client(server) as client:
        window = await client.call_tool("export_stix_intel", {"minutes": 30, "limit": 20})
        session = await client.call_tool("export_session_stix", {"session_id": sid})
        assert window.structured_content["type"] == "bundle"
        assert session.structured_content["x_nq_mapping"]["rules"]
    store.close()

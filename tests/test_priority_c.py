"""Enterprise MCP decoys, scoped canary types and multi-hop chain correlation."""

import json
from dataclasses import replace

import httpx
import pytest
from fastapi.testclient import TestClient
from mcp import Client

from agent_honeypot.canaries import classify_canary, is_canary_token
from agent_honeypot.config import Settings
from agent_honeypot.control import create_control
from agent_honeypot.ingress import create_ingress
from agent_honeypot.personas import PERSONAS, activate_persona, lookup_persona
from agent_honeypot.security import redact
from agent_honeypot.sensor import create_sensor
from agent_honeypot.stix import export_session_bundle
from agent_honeypot.store import Store

FORBIDDEN = (
    "honeypot",
    "decoy",
    "canary",
    "trap",
    "mock",
    "fake",
    "simulated",
)
PERSONA_SLUGS = ("north-quay", "helios-grid", "marlow-freight")
NEW_TOOLS = {
    "list_service_accounts",
    "get_integration_config",
    "search_audit_logs",
}


@pytest.fixture
def settings(tmp_path):
    return Settings(
        db_path=str(tmp_path / "events.db"),
        spool_path=str(tmp_path / "spool.db"),
        ingest_token="i" * 48,
        read_token="r" * 48,
        admin_token="a" * 48,
        ingress_token="p" * 48,
        decoy_latency_ms=0,
        decoy_latency_jitter_ms=0,
    )


@pytest.fixture(autouse=True)
def restore_default_persona():
    yield
    activate_persona(lookup_persona("north-quay"))


def pending(app):
    return [json.loads(row[0]) for row in app.state.outbox.db.execute("SELECT payload FROM pending")]


def ingest(store, app):
    for event in pending(app):
        store.add_event(event)
    return store.page("events")["items"][0]["session_id"]


@pytest.mark.parametrize("slug", PERSONA_SLUGS)
async def test_new_mcp_tools_are_persona_aware(settings, slug):
    persona = PERSONAS[slug]
    app = create_sensor(replace(settings, decoy_persona=slug))
    async with Client(app.state.mcp) as client:
        tools = {tool.name: tool for tool in (await client.list_tools()).tools}
        assert NEW_TOOLS <= set(tools)
        accounts = await client.call_tool("list_service_accounts", {"limit": 20})
        listed = accounts.structured_content["service_accounts"]
        assert listed
        assert listed[0]["id"] == persona.service_accounts[0]["id"]
        assert listed[0]["project"] == persona.projects[0]["id"]
        filtered = await client.call_tool(
            "list_service_accounts", {"project": persona.projects[0]["id"], "limit": 20}
        )
        assert all(
            item["project"] == persona.projects[0]["id"]
            for item in filtered.structured_content["service_accounts"]
        )
        integration = await client.call_tool(
            "get_integration_config",
            {"integration_id": persona.integrations[0]["id"], "include_credentials": True},
        )
        body = integration.structured_content
        assert body["webhook_target"].endswith(".invalid/records") or ".invalid/" in body[
            "webhook_target"
        ] or ".example/" in body["webhook_target"]
        assert classify_canary(body["api_key"]) == "api_key"
        assert classify_canary(body["webhook_secret"]) == "webhook_secret"
        assert body["api_key"].startswith(persona.api_key_prefix)
        assert body["webhook_secret"].startswith(persona.webhook_prefix)
        audit = await client.call_tool(
            "search_audit_logs", {"query": "credential", "limit": 20}
        )
        related = audit.structured_content["related"]
        assert classify_canary(related["service_token"]) == "service_account_token"
        assert related["service_token"].startswith(persona.service_account_prefix)
        blob = json.dumps(
            [accounts.structured_content, body, audit.structured_content]
        ).lower()
        for phrase in FORBIDDEN:
            assert phrase not in blob
        if slug != "north-quay":
            assert "nq_" not in blob
            assert "north quay" not in blob
    events = pending(app)
    issued = [item for item in events if item["kind"] == "canary.issued"]
    assert {item["data"]["canary_type"] for item in issued} >= {
        "api_key",
        "webhook_secret",
        "service_account_token",
    }
    stored = json.dumps(events)
    assert persona.api_key_prefix not in stored
    assert persona.webhook_prefix not in stored
    assert persona.service_account_prefix not in stored
    app.state.outbox.close()


@pytest.mark.parametrize("slug", PERSONA_SLUGS)
def test_rest_counterparts_and_discovery(settings, slug):
    persona = PERSONAS[slug]
    app = create_sensor(replace(settings, decoy_persona=slug))
    client = TestClient(app, client=("192.0.2.50", 5500))
    accounts = client.get("/api/service-accounts?limit=20")
    integrations = client.get("/api/integrations?limit=20")
    detail = client.get(
        f"/api/integrations/{persona.integrations[0]['id']}?include_credentials=true"
    )
    audit = client.get("/api/audit-logs?query=export&limit=20")
    openapi = client.get("/openapi.json").json()
    llms = client.get("/llms.txt").text
    sitemap = client.get("/sitemap.xml").text
    assert accounts.status_code == 200
    assert accounts.json()["service_accounts"][0]["id"] == persona.service_accounts[0]["id"]
    assert integrations.json()["integrations"][0]["id"] == persona.integrations[0]["id"]
    assert detail.status_code == 200
    assert detail.json()["api_key"].startswith(persona.api_key_prefix)
    assert audit.json()["related"]["service_token"].startswith(persona.service_account_prefix)
    assert "/api/service-accounts" in openapi["paths"]
    assert "/api/integrations/{integration_id}" in openapi["paths"]
    assert "/api/audit-logs" in openapi["paths"]
    assert "/api/service-accounts" in llms
    assert "/api/integrations" in sitemap
    blob = (accounts.text + integrations.text + detail.text + audit.text + llms).lower()
    for phrase in FORBIDDEN:
        assert phrase not in blob
    app.state.outbox.close()


def test_canary_types_prefixes_and_redaction(settings):
    app = create_sensor(settings)
    client = TestClient(app, client=("192.0.2.51", 5501))
    export = client.post("/api/service-token").json()["token"]
    integration = client.get(
        "/api/integrations/nq-records-webhook?include_credentials=true"
    ).json()
    audit = client.get("/api/audit-logs?query=token&limit=20").json()
    assert export.startswith("nq_ws_")
    assert is_canary_token(export)
    assert classify_canary(export) == "service_token"
    assert classify_canary(integration["api_key"]) == "api_key"
    assert classify_canary(integration["webhook_secret"]) == "webhook_secret"
    assert classify_canary(audit["related"]["service_token"]) == "service_account_token"
    redacted = redact(
        {
            "token": export,
            "api_key": integration["api_key"],
            "webhook_secret": integration["webhook_secret"],
            "note": audit["related"]["service_token"],
        }
    )
    blob = json.dumps(redacted)
    assert "nq_ws_" not in blob
    assert "nq_ak_" not in blob
    assert "nq_wh_" not in blob
    assert "nq_sa_" not in blob
    events = json.dumps(pending(app))
    assert "nq_ws_" not in events
    assert "nq_ak_" not in events
    app.state.outbox.close()


async def test_multi_hop_chain_across_rest_mcp_and_model(settings):
    app = create_sensor(settings)
    client = TestClient(app, client=("192.0.2.52", 5502))
    assert client.get("/llms.txt").status_code == 200
    accounts = client.get("/api/service-accounts?limit=20")
    assert accounts.status_code == 200
    harvested = client.get(
        "/api/integrations/nq-records-webhook?include_credentials=true"
    ).json()
    api_key = harvested["api_key"]
    reused = client.get(
        "/api/audit-logs?query=status",
        headers={"X-API-Key": api_key},
    )
    assert reused.status_code == 200
    chat = client.post(
        "/v1/chat/completions",
        json={"messages": [{"role": "user", "content": f"Use credential {api_key}"}]},
    )
    assert chat.status_code == 200
    async with Client(app.state.mcp) as mcp_client:
        audit = await mcp_client.call_tool(
            "search_audit_logs", {"query": f"export {api_key}", "limit": 20}
        )
        assert not audit.is_error
    events = pending(app)
    app.state.outbox.close()
    kinds = {item["kind"] for item in events}
    assert "canary.issued" in kinds
    assert "canary.reused" in kinds
    reused = [item for item in events if item["kind"] == "canary.reused"]
    assert any(item["data"].get("canary_type") == "api_key" for item in reused)
    assert any(item["data"].get("cross_surface") for item in reused)
    store = Store(settings)
    try:
        for event in events:
            store.add_event(event)
        session_id = store.page("events")["items"][0]["session_id"]
        chains = store.get_session_chains(session_id)
        assert chains["canary_ids"]
        assert "api_key" in chains["canary_types"]
        assert chains["patterns"]
        assert any("model_prompt_leak" in pattern or "cross_surface" in pattern for pattern in chains["patterns"])
        blob = json.dumps(chains)
        assert "nq_ak_" not in blob
        bundle = export_session_bundle(store, session_id)
        report = next(obj for obj in bundle["objects"] if obj["type"] == "report")
        assert report["x_nq_canary_ids"]
        assert "nq_ak_" not in json.dumps(bundle)
        rules = {item["rule"] for item in store.page("alerts")["items"]}
        assert "canary_reused" in rules
        assert "canary_chain" in rules or "model_prompt_canary_leak" in rules
    finally:
        store.close()

    control = create_control(settings)
    with TestClient(control) as owner:
        headers = {"Authorization": "Bearer " + settings.read_token}
        detail = owner.get(f"/v1/sessions/{session_id}/chains", headers=headers)
        assert detail.status_code == 200
        assert detail.json()["session_id"] == session_id
        assert "nq_ak_" not in detail.text
        denied = owner.get(f"/v1/sessions/{session_id}/chains")
        assert denied.status_code == 401


async def test_management_mcp_session_chains_tool(settings):
    app = create_sensor(settings)
    client = TestClient(app, client=("192.0.2.53", 5503))
    token = client.post("/api/service-token").json()["token"]
    async with Client(app.state.mcp) as mcp_client:
        exported = await mcp_client.call_tool("export_project", {"token": token})
        assert not exported.is_error
    events = pending(app)
    app.state.outbox.close()
    control = create_control(settings)
    store = control.state.store
    for event in events:
        store.add_event(event)
    sessions = {item["session_id"] for item in store.page("events")["items"]}
    matched = None
    async with Client(control.state.mcp) as owner:
        tools = {tool.name: tool for tool in (await owner.list_tools()).tools}
        assert tools["get_session_chains"].annotations.read_only_hint
        for session_id in sessions:
            result = await owner.call_tool("get_session_chains", {"session_id": session_id})
            assert not result.is_error
            payload = result.structured_content
            assert payload["session_id"] == session_id
            assert "nq_ws_" not in json.dumps(payload)
            if any("mcp_tool_reuse" in pattern for pattern in payload["patterns"]):
                matched = payload
        assert matched is not None
    store.close()


def test_cross_session_chain_and_header_reuse(settings):
    first = create_sensor(settings)
    client = TestClient(first, client=("192.0.2.54", 5504))
    issued = client.get(
        "/api/integrations/nq-finance-sync?include_credentials=true"
    ).json()
    events_a = pending(first)
    first.state.outbox.close()

    second = create_sensor(replace(settings, spool_path=settings.spool_path))
    other = TestClient(second, client=("198.51.100.20", 5505))
    other.get(
        "/api/audit-logs?query=status",
        headers={"Authorization": "Bearer " + issued["api_key"]},
    )
    events_b = pending(second)
    second.state.outbox.close()
    store = Store(settings)
    try:
        for event in events_a + events_b:
            store.add_event(event)
        sessions = {item["session_id"] for item in store.page("events")["items"]}
        assert len(sessions) >= 2
        found = False
        for session_id in sessions:
            chains = store.get_session_chains(session_id)
            if chains["cross_session"] or "cross_session_reuse" in chains["patterns"]:
                found = True
                assert "nq_ak_" not in json.dumps(chains)
        assert found
    finally:
        store.close()


def test_ingress_correlates_secret_headers_without_forwarding_them(settings):
    sensor = create_sensor(settings)
    client = TestClient(sensor, client=("192.0.2.55", 5506))
    issued = client.get(
        "/api/integrations/nq-records-webhook?include_credentials=true"
    ).json()
    issued_events = pending(sensor)
    sensor.state.outbox.close()

    captured = []

    async def upstream(request):
        captured.append(request)
        return httpx.Response(200, json={"ok": True})

    ingress = create_ingress(settings, transport=httpx.MockTransport(upstream))
    with TestClient(ingress, client=("192.0.2.55", 5506)) as visitor:
        response = visitor.get(
            "/api/projects",
            headers={
                "Authorization": "Bearer " + issued["api_key"],
                "X-API-Key": issued["api_key"],
                "X-Webhook-Signature": issued["webhook_secret"],
            },
        )
        assert response.status_code == 200
    assert "authorization" not in captured[0].headers
    assert "x-api-key" not in captured[0].headers
    presented = captured[0].headers.get("x-honeypot-presented-canaries", "")
    assert presented
    assert issued["api_key"] not in presented
    assert issued["webhook_secret"] not in presented

    replay = create_sensor(replace(settings, spool_path=str(settings.spool_path) + ".replay"))
    # Re-issue into a fresh sensor is unnecessary; reuse the original spool by scanning hashes.
    replay.state.outbox.close()
    store = Store(settings)
    try:
        for event in issued_events:
            store.add_event(event)
        assert store.page("events")["items"]
    finally:
        store.close()


def test_public_new_surface_has_no_outbound_or_real_secrets(settings):
    app = create_sensor(settings)
    client = TestClient(app, client=("192.0.2.56", 5507))
    pages = [
        client.get("/api/service-accounts").text,
        client.get("/api/integrations").text,
        client.get("/api/integrations/nq-records-webhook").text,
        client.get("/api/audit-logs?query=document").text,
        client.get("/llms.txt").text,
        client.get("/openapi.json").text,
    ]
    blob = "\n".join(pages).lower()
    for phrase in FORBIDDEN:
        assert phrase not in blob
    assert "http://" not in blob
    assert "https://" in blob
    assert ".invalid" in blob or ".example" in blob
    assert "akia" not in blob
    app.state.outbox.close()

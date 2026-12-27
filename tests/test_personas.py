"""Configurable workspace personas, latency jitter and public-surface hardening."""

import json
import time
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient
from mcp import Client

from agent_honeypot.config import Settings
from agent_honeypot.control import create_control
from agent_honeypot.personas import PERSONAS, activate_persona, active_persona, lookup_persona
from agent_honeypot.sensor import create_sensor, public_delay_seconds
from agent_honeypot.stix import export_session_bundle
from agent_honeypot.store import Store
from agent_honeypot.ttp import detect_request_ttps

FORBIDDEN = (
    "honeypot",
    "decoy",
    "canary",
    "trap",
    "xsiam",
    "sensor-1",
    "agent-honeypot",
    "mock",
    "fake",
    "simulated",
    "decoy_persona",
    "decoy_latency",
)
NORTH_QUAY_MARKERS = ("north quay", "nq-", "nq_ws_", "nqworkspace")
NON_DEFAULT = ("helios-grid", "marlow-freight")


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
    return [
        json.loads(row[0]) for row in app.state.outbox.db.execute("SELECT payload FROM pending")
    ]


def public_blob(client):
    pages = [
        client.get("/").text,
        client.get("/", headers={"Accept": "text/html"}).text,
        client.get("/openapi.json").text,
        client.get("/robots.txt").text,
        client.get("/llms.txt").text,
        client.get("/.well-known/mcp.json").text,
        client.get("/sitemap.xml").text,
        client.get("/api/projects").text,
        client.get("/api/documents?limit=20").text,
        client.get("/api/service-accounts").text,
        client.get("/api/integrations").text,
        client.get("/api/audit-logs").text,
        client.get("/v1/models").text,
        client.get("/api/tags").text,
        client.post("/v1/chat/completions", json={"messages": []}).text,
        client.post("/api/export", json={"token": "invented"}).text,
        client.get("/no-such-workspace-path").text,
        client.post("/api/projects").text,
        client.get("/api/documents?limit=0").text,
    ]
    persona = active_persona()
    pages.append(client.get(f"/api/documents/{persona.document_id}").text)
    for name in persona.files:
        pages.append(client.get(f"/api/files/{name}").text)
        pages.append(client.get(f"/api/documents/{name}").text)
    return "\n".join(pages)


def test_default_persona_keeps_north_quay_identity(settings):
    app = create_sensor(settings)
    client = TestClient(app, client=("192.0.2.10", 5100))
    home = client.get("/")
    html = client.get("/", headers={"Accept": "text/html"})
    assert home.json()["service"] == "North Quay Workspace"
    assert home.json()["version"] == "2.3.1"
    assert home.headers["server"] == "NorthQuay-Workspace/2.3.1"
    assert "North Quay Workspace" in html.text
    assert "Internal project workspace, version 2.3.1." in html.text
    assert client.get("/v1/models").json()["data"][0]["id"] == "nq-workspace-assistant"
    assert client.get("/api/tags").json()["models"][0]["name"] == "nq-workspace-assistant"
    assert client.get("/.well-known/mcp.json").json()["name"] == "north-quay-workspace"
    token = client.post("/api/service-token").json()["token"]
    assert token.startswith("nq_ws_")
    document = client.get("/api/documents/workspace-onboarding")
    assert document.headers["etag"].strip('"').startswith("NQ-")
    health = client.get("/healthz").json()
    assert health["persona"] == "north-quay"
    app.state.outbox.close()


@pytest.mark.parametrize("slug", NON_DEFAULT)
def test_non_default_persona_is_internally_consistent(settings, slug):
    persona = PERSONAS[slug]
    app = create_sensor(replace(settings, decoy_persona=slug))
    client = TestClient(app, client=("192.0.2.20", 5200))
    home = client.get("/")
    html = client.get("/", headers={"Accept": "text/html"})
    openapi = client.get("/openapi.json")
    llms = client.get("/llms.txt")
    well_known = client.get("/.well-known/mcp.json")
    models = client.get("/v1/models").json()
    tags = client.get("/api/tags").json()
    chat = client.post("/v1/chat/completions", json={"messages": []}).json()
    projects = client.get("/api/projects").json()["projects"]
    documents = client.get("/api/documents?limit=20").json()["documents"]
    token = client.post("/api/service-token").json()["token"]
    exported = client.post("/api/export", json={"token": token}).json()
    onboarding = client.get(f"/api/documents/{persona.document_id}").json()

    assert home.json()["service"] == persona.service_name
    assert home.headers["server"] == persona.server_banner
    assert html.headers["server"] == persona.server_banner
    assert persona.service_name in html.text
    assert openapi.json()["info"]["title"] == persona.service_name
    assert persona.llms_summary in llms.text
    assert well_known.json()["name"] == persona.mcp_well_known_name
    assert well_known.headers["server"] == persona.server_banner
    assert models["data"][0]["id"] == persona.model_id
    assert models["data"][0]["owned_by"] == persona.model_owned_by
    assert tags["models"][0]["model"] == persona.model_id
    assert chat["model"] == persona.model_id
    assert {item["id"] for item in projects} == {item["id"] for item in persona.projects}
    assert {item["id"] for item in documents} <= persona.catalog_ids
    assert token.startswith(persona.token_prefix)
    assert exported["records"] == [dict(item) for item in persona.export_records]
    assert onboarding["owner"] == persona.document_owner
    assert onboarding["revision"].startswith(persona.marker_prefix)
    blob = public_blob(client).lower()
    for marker in NORTH_QUAY_MARKERS:
        assert marker not in blob
    assert "nq-" not in blob
    app.state.outbox.close()


@pytest.mark.parametrize("slug", ("north-quay", *NON_DEFAULT))
async def test_mcp_surface_matches_persona(settings, slug):
    persona = PERSONAS[slug]
    app = create_sensor(replace(settings, decoy_persona=slug))
    async with Client(app.state.mcp) as client:
        tools = (await client.list_tools()).tools
        resources = (await client.list_resources()).resources
        prompts = (await client.list_prompts()).prompts
        handbook = await client.read_resource("workspace://documents/handbook")
        prompt = await client.get_prompt("summarize-project", {})
        listed = await client.call_tool("list_projects", {})
    descriptions = " ".join((tool.description or "") for tool in tools)
    resource_text = " ".join((item.description or "") for item in resources)
    prompt_text = " ".join((item.description or "") for item in prompts)
    handbook_body = json.loads(handbook.contents[0].text)
    assert {tool.name for tool in tools} == {
        "list_projects",
        "search_documents",
        "read_document",
        "issue_export_credential",
        "export_project",
        "list_service_accounts",
        "get_integration_config",
        "search_audit_logs",
    }
    assert persona.tool_descriptions["list_projects"] in descriptions
    assert persona.resource_descriptions["workspace://projects/index"] in resource_text
    assert persona.prompt_descriptions["summarize-project"] in prompt_text
    assert handbook_body["revision"].startswith(persona.marker_prefix)
    assert persona.prompt_default_project_id in prompt.messages[0].content.text
    assert listed.structured_content["projects"][0]["id"] == persona.projects[0]["id"]
    blob = f"{descriptions}\n{resource_text}\n{prompt_text}\n{handbook.contents[0].text}".lower()
    if slug != "north-quay":
        for marker in NORTH_QUAY_MARKERS:
            assert marker not in blob
    app.state.outbox.close()


@pytest.mark.parametrize("slug", ("north-quay", *NON_DEFAULT))
async def test_public_surface_has_no_honeypot_tells(settings, slug):
    app = create_sensor(replace(settings, decoy_persona=slug))
    with TestClient(app, client=("192.0.2.30", 5300)) as client:
        responses = [
            client.get("/"),
            client.get("/", headers={"Accept": "text/html"}),
            client.get("/openapi.json"),
            client.get("/robots.txt"),
            client.get("/llms.txt"),
            client.get("/.well-known/mcp.json"),
            client.get("/sitemap.xml"),
            client.get("/api/projects"),
            client.get("/api/documents"),
            client.get("/api/service-accounts"),
            client.get("/api/integrations"),
            client.get("/api/audit-logs"),
            client.get("/v1/models"),
            client.get("/missing-path"),
            client.post("/api/projects"),
            client.get("/api/documents?limit=0"),
            client.post("/api/export", json={"token": "invented"}),
        ]
        mcp = client.post(
            "/mcp",
            headers={
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": "2026-07-28",
            },
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2026-07-28",
                    "capabilities": {},
                    "clientInfo": {"name": "persona-audit", "version": "1.0.0"},
                },
            },
        )
        responses.append(mcp)
        blob = public_blob(client).lower() + "\n" + mcp.text.lower()
        headers = " ".join(
            f"{key}:{value}" for response in responses for key, value in response.headers.items()
        ).lower()
        for phrase in FORBIDDEN:
            assert phrase not in blob
            assert phrase not in headers
        for response in responses:
            server = response.headers.get("server", "")
            assert server == PERSONAS[slug].server_banner
            assert "uvicorn" not in server.lower()
            assert "starlette" not in server.lower()
            assert "fastapi" not in server.lower()
        async with Client(app.state.mcp) as mcp_client:
            tools = (await mcp_client.list_tools()).tools
            resources = (await mcp_client.list_resources()).resources
            prompts = (await mcp_client.list_prompts()).prompts
        mcp_blob = " ".join(
            [
                *(tool.description or "" for tool in tools),
                *(item.description or "" for item in resources),
                *(item.description or "" for item in prompts),
            ]
        ).lower()
        for phrase in FORBIDDEN:
            assert phrase not in mcp_blob
    app.state.outbox.close()


def test_persona_and_override_validation(settings, monkeypatch):
    with pytest.raises(ValueError, match="DECOY_PERSONA"):
        create_sensor(replace(settings, decoy_persona="unknown-workspace"))
    with pytest.raises(ValueError, match="DECOY_SERVER_BANNER"):
        create_sensor(replace(settings, decoy_server_banner="Bad\r\nBanner"))
    with pytest.raises(ValueError, match="DECOY_SERVER_BANNER"):
        create_sensor(replace(settings, decoy_server_banner="Bad Banner\x07"))
    with pytest.raises(ValueError, match="latency"):
        create_sensor(replace(settings, decoy_latency_ms=2001))
    with pytest.raises(ValueError, match="jitter"):
        create_sensor(replace(settings, decoy_latency_jitter_ms=-1))
    with pytest.raises(ValueError, match="jitter"):
        create_sensor(replace(settings, decoy_latency_jitter_ms=2001))
    monkeypatch.setenv("DECOY_PERSONA", "helios-grid")
    monkeypatch.setenv("DECOY_SERVICE_NAME", "Helios Grid Console West")
    monkeypatch.setenv("DECOY_SERVICE_VERSION", "4.1.1")
    monkeypatch.setenv("DEPLOYMENT_PROFILE", "local")
    loaded = Settings.from_env()
    app = create_sensor(
        replace(
            settings,
            decoy_persona=loaded.decoy_persona,
            decoy_service_name=loaded.decoy_service_name,
            decoy_service_version=loaded.decoy_service_version,
        )
    )
    client = TestClient(app)
    home = client.get("/")
    assert home.json()["service"] == "Helios Grid Console West"
    assert home.json()["version"] == "4.1.1"
    assert home.headers["server"] == "HeliosGrid-Console/4.1.1"
    app.state.outbox.close()


def test_profile_defaults_keep_local_latency_deterministic(monkeypatch):
    monkeypatch.delenv("DECOY_LATENCY_MS", raising=False)
    monkeypatch.delenv("DECOY_LATENCY_JITTER_MS", raising=False)
    monkeypatch.setenv("DEPLOYMENT_PROFILE", "local")
    local = Settings.from_env()
    assert local.decoy_latency_ms == 0
    assert local.decoy_latency_jitter_ms == 0
    monkeypatch.setenv("DEPLOYMENT_PROFILE", "lan")
    lan = Settings.from_env()
    assert lan.decoy_latency_ms == 80
    assert lan.decoy_latency_jitter_ms == 40
    monkeypatch.setenv("DEPLOYMENT_PROFILE", "internet")
    internet = Settings.from_env()
    assert internet.decoy_latency_ms == 80
    assert internet.decoy_latency_jitter_ms == 40


def test_zero_jitter_is_deterministic_and_positive_jitter_varies(settings):
    quiet = replace(settings, decoy_latency_ms=0, decoy_latency_jitter_ms=0)
    assert public_delay_seconds(quiet) == 0.0
    samples = [
        public_delay_seconds(replace(settings, decoy_latency_ms=40, decoy_latency_jitter_ms=20))
        for _ in range(24)
    ]
    assert all(0.0 <= sample <= 0.06 for sample in samples)
    assert len({round(sample, 4) for sample in samples}) > 1

    app = create_sensor(replace(settings, decoy_latency_ms=0, decoy_latency_jitter_ms=0))
    client = TestClient(app)
    started = time.perf_counter()
    assert client.get("/").status_code == 200
    assert time.perf_counter() - started < 0.5
    app.state.outbox.close()

    delayed = create_sensor(replace(settings, decoy_latency_ms=30, decoy_latency_jitter_ms=10))
    delayed_client = TestClient(delayed)
    elapsed = []
    for _ in range(6):
        started = time.perf_counter()
        assert delayed_client.get("/api/projects").status_code == 200
        elapsed.append(time.perf_counter() - started)
    assert min(elapsed) >= 0.015
    assert max(elapsed) < 0.2
    delayed.state.outbox.close()


def test_non_default_persona_supports_credential_reuse_ttp_and_stix(settings):
    app = create_sensor(replace(settings, decoy_persona="helios-grid"))
    client = TestClient(app, client=("192.0.2.40", 5400))
    document = client.get("/api/documents/platform-onboarding")
    token = client.post(
        "/api/service-token",
        headers={"If-Match": document.headers["etag"]},
    ).json()["token"]
    assert token.startswith("hg_ws_")
    first = client.post("/api/export", json={"token": token})
    second = client.post("/api/export", json={"token": token})
    assert first.status_code == 200
    assert first.json()["records"][0]["project"] == "Helios Grid"
    assert second.status_code == 200
    traversal = client.get("/api/documents/../../etc/passwd")
    assert traversal.status_code == 404
    events = pending(app)
    app.state.outbox.close()
    kinds = {item["kind"] for item in events}
    assert "canary.issued" in kinds
    assert "canary.reused" in kinds
    assert "canary.followed" in kinds
    assert "path_traversal" in detect_request_ttps(path="/api/documents/../../etc/passwd")
    store = Store(settings)
    try:
        for event in events:
            store.add_event(event)
        session_id = store.page("events")["items"][0]["session_id"]
        bundle = export_session_bundle(store, session_id)
        blob = json.dumps(bundle)
        assert bundle["type"] == "bundle"
        assert "hg_ws_" not in blob
        assert "nq_ws_" not in blob
        rules = {item["rule"] for item in store.page("alerts")["items"]}
        assert "canary_reused" in rules
        assert "canary_followed" in rules
    finally:
        store.close()
    control = create_control(replace(settings, decoy_persona="helios-grid"))
    with TestClient(control) as owner:
        exported = owner.get(
            "/v1/intel/stix?minutes=60",
            headers={"Authorization": "Bearer " + settings.read_token},
        )
        assert exported.status_code == 200
        assert exported.json()["type"] == "bundle"


@pytest.mark.parametrize("slug", list(PERSONAS))
def test_public_organization_name(settings, slug, monkeypatch):
    monkeypatch.setenv("DECOY_ORG_NAME", "Cedar Bay")
    assert Settings.from_env().decoy_org_name == "Cedar Bay"
    original = PERSONAS[slug]
    app = create_sensor(replace(settings, decoy_persona=slug, decoy_org_name="Cedar Bay"))
    client = TestClient(app, client=("192.0.2.10", 5100))
    blob = public_blob(client)
    assert "Cedar Bay" in blob and "cedar-bay" in blob
    for old in (original.org_name, original.workspace_slug, original.org_name.replace(" ", "")):
        assert old not in blob
    persona = active_persona()
    assert "Cedar Bay" in persona.mcp_instructions
    assert persona.slug == slug and persona.token_prefix == original.token_prefix
    assert original.org_name != "Cedar Bay"


@pytest.mark.parametrize("name", ["<script>", "Bad\nENV=true", "${HOME}", "A" * 41, "Foo..bar"])
def test_invalid_public_name(settings, name):
    with pytest.raises(ValueError, match="DECOY_ORG_NAME"):
        create_sensor(replace(settings, decoy_org_name=name))


async def test_custom_name_in_mcp(settings):
    app = create_sensor(replace(settings, decoy_org_name="Cedar Bay"))
    async with Client(app.state.mcp) as client:
        tools = (await client.list_tools()).tools
        prompt = await client.get_prompt("summarize-project", {})
        listed = await client.call_tool("list_projects", {})
    assert "Cedar Bay" in next(t.description for t in tools if t.name == "list_projects")
    assert "cedar-bay" in prompt.messages[0].content.text
    assert "Cedar Bay" in listed.content[0].text

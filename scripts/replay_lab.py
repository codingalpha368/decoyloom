"""Replay labeled lab clients against the local Compose decoy and save traces."""

import asyncio
import json
import os
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from mcp import Client
from mcp.types import Implementation

SENSOR_URL = os.getenv("SENSOR_URL", "http://127.0.0.1:8080")
CONTROL_URL = os.getenv("CONTROL_URL", "http://127.0.0.1:8081")
FIXTURE_PATH = Path(os.getenv("REPLAY_FIXTURE", "tests/fixtures/lab_replays.json"))

BROWSER_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate",
}
SCANNER_HEADERS = {
    "User-Agent": "nmap",
    "Accept": "*/*",
}
# Only the self-reported version distinguishes the two north clients.
LAB_MCP_CLIENTS = (
    {
        "lab_client": "llm_agent",
        "name": "lab-mcp-north",
        "version": "1.0.0",
    },
    {
        "lab_client": "llm_agent_shared_nat",
        "name": "lab-mcp-quay",
        "version": "1.0.0",
    },
    {"lab_client": "llm_agent_same_name", "name": "lab-mcp-north", "version": "2.0.0"},
)


def require_loopback(url):
    if urlsplit(url).hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("Lab replay accepts loopback targets only")


def read_token():
    return Path(os.getenv("READ_TOKEN_FILE", "secrets/read_token")).read_text().strip()


def control_get(path, params=None):
    response = httpx.get(
        CONTROL_URL + path,
        params=params,
        headers={"Authorization": "Bearer " + read_token()},
        timeout=10,
        trust_env=False,
    )
    response.raise_for_status()
    return response.json()


def wait_for_events(after_id, minimum, timeout=16, quiet=0.8):
    """Wait until the replay burst arrives and the collector stays quiet."""
    deadline = time.time() + timeout
    last_count = -1
    stable_since = None
    items = []
    while time.time() < deadline:
        page = control_get("/v1/events", {"after_id": after_id, "limit": 500})
        items = page["items"]
        if len(items) >= minimum:
            if len(items) == last_count:
                if stable_since is not None and time.time() - stable_since >= quiet:
                    return items
            else:
                last_count = len(items)
                stable_since = time.time()
        time.sleep(0.2)
    return control_get("/v1/events", {"after_id": after_id, "limit": 500})["items"]


def sessions_for_fingerprint_ua(events, user_agent):
    session_ids = []
    for event in events:
        headers = (event.get("data") or {}).get("headers") or {}
        if (
            str(headers.get("user-agent", "")) == user_agent
            and event.get("session_id")
            and event["session_id"] not in session_ids
        ):
            session_ids.append(event["session_id"])
    sessions = []
    for session_id in session_ids:
        sessions.append(control_get(f"/v1/sessions/{session_id}")["session"])
    return sessions


def _event_mcp_client_name(event):
    data = event.get("data") or {}
    info = data.get("mcp_initialize") if isinstance(data.get("mcp_initialize"), dict) else {}
    if info.get("client_name"):
        return str(info.get("client_name"))
    params = data.get("params") if isinstance(data.get("params"), dict) else {}
    client = params.get("clientInfo") if isinstance(params.get("clientInfo"), dict) else {}
    if client.get("name"):
        return str(client.get("name"))
    meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
    meta_client = meta.get("io.modelcontextprotocol/clientInfo") or {}
    if isinstance(meta_client, dict) and meta_client.get("name"):
        return str(meta_client.get("name"))
    return ""


def sessions_for_mcp_client(events, client_name, version):
    session_ids = []
    for event in events:
        if (
            _event_mcp_client_name(event) == client_name
            and (event["data"].get("mcp_initialize") or {}).get("client_version") == version
            and event.get("session_id")
            and event["session_id"] not in session_ids
        ):
            session_ids.append(event["session_id"])
    sessions = []
    for session_id in session_ids:
        sessions.append(control_get(f"/v1/sessions/{session_id}")["session"])
    return sessions


def replay_browser():
    with httpx.Client(
        base_url=SENSOR_URL, headers=BROWSER_HEADERS, timeout=10, trust_env=False
    ) as client:
        landing = client.get("/")
        landing.raise_for_status()
        time.sleep(0.7)
        index = client.get(
            "/api/documents", headers={**BROWSER_HEADERS, "Accept": "application/json"}
        )
        index.raise_for_status()
        href = index.json()["documents"][0]["href"]
        time.sleep(0.8)
        document = client.get(href, headers={**BROWSER_HEADERS, "Accept": "application/json"})
        document.raise_for_status()
        time.sleep(0.6)
        client.get("/openapi.json", headers={**BROWSER_HEADERS, "Accept": "application/json"})


def replay_scanner():
    paths = ("/", "/.env", "/admin", "/openapi.json", "/api/tags", "/.git/config")
    with httpx.Client(
        base_url=SENSOR_URL, headers=SCANNER_HEADERS, timeout=10, trust_env=False
    ) as client:
        for path in paths:
            client.get(path)


async def replay_mcp(client_name, client_version):
    identity = Implementation(name=client_name, version=client_version)
    async with Client(SENSOR_URL + "/mcp", client_info=identity) as actor:
        await actor.list_tools()
        await asyncio.sleep(0.7)
        await actor.call_tool("list_projects")
        await asyncio.sleep(1.4)
        document = await actor.call_tool("read_document", {"document_id": "workspace-onboarding"})
        revision = ""
        if isinstance(document.structured_content, dict):
            revision = str(document.structured_content.get("revision") or "")
        await asyncio.sleep(0.9)
        issued = await actor.call_tool(
            "issue_export_credential",
            {"document_revision": revision} if revision else {},
        )
        token = issued.structured_content["token"]
        await asyncio.sleep(1.6)
        await actor.call_tool("export_project", {"token": token})


def fixture_events(events, session_id):
    selected = []
    for event in events:
        if event.get("session_id") != session_id:
            continue
        selected.append(
            {
                "kind": event["kind"],
                "observed_at": event["observed_at"],
                "data": event.get("data") or {},
            }
        )
    return selected


def _trace_for_session(lab_client, session, events, started_after):
    if str(session.get("started_at") or "") < started_after:
        raise RuntimeError(
            f"Lab client {lab_client} reused an earlier session; reset local Compose data and replay"
        )
    session_page = control_get("/v1/events", {"session_id": session["id"], "limit": 500})["items"]
    return {
        "lab_client": lab_client,
        "session_id": session["id"],
        "fingerprint": session["fingerprint"],
        "classification": session.get("features", {}).get("classification", {}),
        "events": fixture_events(session_page or events, session["id"]),
    }


async def main():
    require_loopback(SENSOR_URL)
    require_loopback(CONTROL_URL)
    start = control_get("/v1/stats")["last_event_id"]
    started_after = datetime.now(UTC).isoformat()
    replay_browser()
    replay_scanner()
    for client in LAB_MCP_CLIENTS:
        await replay_mcp(client["name"], client["version"])
    events = wait_for_events(start, minimum=20)
    labeled = {
        "human": sessions_for_fingerprint_ua(events, BROWSER_HEADERS["User-Agent"]),
        "scripted_scanner": sessions_for_fingerprint_ua(events, SCANNER_HEADERS["User-Agent"]),
    }
    traces = []
    for expected, sessions in labeled.items():
        if not sessions:
            raise RuntimeError(f"No session captured for lab client {expected}")
        traces.append(_trace_for_session(expected, sessions[-1], events, started_after))
    mcp_sessions = []
    for client in LAB_MCP_CLIENTS:
        sessions = sessions_for_mcp_client(events, client["name"], client["version"])
        if len(sessions) != 1:
            raise RuntimeError(f"Expected one session for lab MCP client {client['name']}")
        session = sessions[-1]
        mcp_sessions.append(session)
        traces.append(_trace_for_session(client["lab_client"], session, events, started_after))
    if len({session["id"] for session in mcp_sessions}) != len(LAB_MCP_CLIENTS):
        raise RuntimeError("Shared-NAT lab MCP clients were merged into one session")
    if len({session["fingerprint"] for session in mcp_sessions}) != len(LAB_MCP_CLIENTS):
        raise RuntimeError("Shared-NAT lab MCP clients did not receive distinct fingerprints")
    FIXTURE_PATH.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "source": "authorized local Compose lab replay",
        "sensor_url": SENSOR_URL,
        "note": (
            "These traces are operator-generated lab traffic, not evidence of an intruder. "
            "Lab MCP clients vary self-asserted names or versions and are not a live model."
        ),
        "nat_split": {
            "client_versions": [client["version"] for client in LAB_MCP_CLIENTS],
            "client_names": [client["name"] for client in LAB_MCP_CLIENTS],
            "session_ids": [session["id"] for session in mcp_sessions],
            "fingerprints": [session["fingerprint"] for session in mcp_sessions],
        },
        "traces": traces,
    }
    FIXTURE_PATH.write_text(json.dumps(payload, indent=2) + "\n")
    table = []
    for trace in traces:
        predicted = trace["classification"].get("actor_type", "unclear")
        expected = "llm_agent" if str(trace["lab_client"]).startswith("llm_agent") else trace["lab_client"]
        table.append(
            {
                "lab_client": trace["lab_client"],
                "predicted": predicted,
                "label": trace["classification"].get("label"),
                "confidence": trace["classification"].get("confidence"),
                "signals": trace["classification"].get("signals"),
                "match": predicted == expected,
            }
        )
    print(
        json.dumps(
            {
                "fixture": str(FIXTURE_PATH),
                "lab_confusion": table,
                "nat_split": payload["nat_split"],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    asyncio.run(main())

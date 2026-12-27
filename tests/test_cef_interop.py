"""Synthetic sensor through owner API to CEF, with optional independent decoding."""

import json
import os
import subprocess
from contextlib import closing
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from test_local_console import script

from agent_honeypot import collectors
from agent_honeypot.canaries import CANARY_TYPES
from agent_honeypot.config import Settings
from agent_honeypot.control import create_control
from agent_honeypot.personas import PERSONAS, activate_persona, active_persona
from agent_honeypot.sensor import create_sensor

# timberio/vector:0.49.0-debian. No mounts, published ports or network at runtime.
VECTOR = "timberio/vector@sha256:6a56f8ee78e014d53a32fd7c6f6be9c18244fe861d938932fad8d6e65d3f5926"


def decode(lines):
    messages = []
    for line in lines:
        length, payload = collectors.syslog_frame(line).split(b" ", 1)
        assert int(length) == len(payload)
        messages.extend([line, payload.decode()])
    result = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-i",
            "--network",
            "none",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--user",
            "65534:65534",
            "--memory",
            "256m",
            VECTOR,
            "vrl",
            (
                'if starts_with(string!(.line), "<") { .line = parse_syslog!(string!(.line)).message }\n'
                "parse_cef!(string!(.line))"
            ),
        ],
        input="".join(json.dumps({"line": msg}) + "\n" for msg in messages),
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
    )
    parsed = [json.loads(row) for row in result.stdout.splitlines()]
    assert len(parsed) == len(messages)
    assert parsed[::2] == parsed[1::2]
    return parsed[::2]


@pytest.fixture
def forward(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    previous = active_persona()
    yield script("forward_http")
    activate_persona(previous)


@pytest.mark.parametrize("slug", PERSONAS)
async def test_persona_to_cef(forward, tmp_path, slug):
    config = Settings(
        db_path=str(tmp_path / "events.db"),
        spool_path=str(tmp_path / "queue.db"),
        ingest_token="i" * 48,
        read_token="r" * 48,
        admin_token="a" * 48,
        ingress_token="p" * 48,
        decoy_persona=slug,
        decoy_latency_ms=0,
        decoy_latency_jitter_ms=0,
    )
    persona = PERSONAS[slug]
    sensor = create_sensor(config)
    client = TestClient(sensor, client=("192.0.2.28", 59112))
    with closing(sensor.state.outbox) as queue:
        filename = next(iter(persona.files))
        preview = client.get("/api/documents/" + filename).raise_for_status().json()
        item = (
            client.get(
                "/api/integrations/" + persona.integrations[0]["id"] + "?include_credentials=true"
            )
            .raise_for_status()
            .json()
        )
        account = client.get("/api/audit-logs?query=token&limit=20").raise_for_status().json()
        tokens = [
            item["api_key"],
            item["webhook_secret"],
            account["related"]["service_token"],
            client.post("/api/service-token").raise_for_status().json()["token"],
        ]
        for token in tokens:
            client.post(
                "/v1/chat/completions", json={"messages": [{"role": "user", "content": token}]}
            ).raise_for_status()
        pending = [
            json.loads(row[0])
            for row in queue.db.execute("SELECT payload FROM pending ORDER BY rowid")
        ]
    control = create_control(config)
    with closing(control.state.store) as db:
        for event in pending:
            db.add_event(event)
        events = db.page("events")["items"]
        lines = [forward.event_cef(e) for e in events]
        alerts = db.page("alerts")["items"]
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=control),
            base_url="http://127.0.0.1:8081",
            headers={"Authorization": "Bearer " + config.read_token},
        ) as api:
            for alert in alerts:
                record = await forward.enrich(api, alert, tmp_path / "unused")
                lines.append(forward.cef(record))
    assert all(token not in "\n".join(lines) for token in tokens + [preview["revision"]])
    assert len({line.split("externalId=")[1].split()[0] for line in lines}) == len(lines)
    if os.getenv("CEF_VECTOR_TEST") == "1":
        rows = decode(lines)
        for row, source in zip(rows, events + alerts, strict=True):
            assert row["deviceEventClassId"] == source.get("kind", source.get("rule"))
            assert row["src"] == source["source_ip"] and row["cs1"] == source["session_id"]
            assert row["cs6"] == "not_established"
            assert int(row["cn2"]) == source.get("event_id", source["id"])
        metadata = [json.loads(row["msg"]) for row in rows]
    else:
        metadata = [json.loads(line.split(" msg=", 1)[1]) for line in lines]
    doc = next(m for m in metadata if m.get("attachment") == filename)
    assert doc["document_id"] == filename and len(doc["revision_sha256"]) == 64
    assert doc["related_documents"] == [row["id"] for row in preview["related"]]
    reuse = [m for m in metadata if m.get("reuse_surface") == "model"]
    assert {m["canary_type"] for m in reuse} == set(CANARY_TYPES)
    assert all(m["cross_surface"] and m["issued_surface"] == "rest" for m in reuse)
    enriched = [m["canary"] for m in metadata if m.get("canary", {}).get("reuse_surface")]
    assert {m["canary_id"] for m in enriched} == {m["canary_id"] for m in reuse}

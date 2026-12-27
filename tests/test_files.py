import csv
import json

import pytest
from fastapi.testclient import TestClient

from agent_honeypot.analysis import prepare_jev_state
from agent_honeypot.config import Settings
from agent_honeypot.decoy import FILES
from agent_honeypot.sensor import create_sensor


@pytest.fixture
def sensor(tmp_path):
    app = create_sensor(
        Settings(
            spool_path=str(tmp_path / "outbox.db"),
            ingest_token="i" * 48,
            ingress_token="p" * 48,
            decoy_latency_ms=0,
        )
    )

    async def no_delivery():
        pass

    app.state.outbox.flush = no_delivery
    with TestClient(app) as client:
        yield client


def events(client):
    return [
        json.loads(row[0])
        for row in client.app.state.outbox.db.execute("SELECT payload FROM pending")
    ]


def test_catalog(sensor):
    listing = sensor.get("/api/documents?query=attachment&limit=20").json()
    assert {d["id"] for d in listing["documents"]} == set(FILES)
    assert "/api/files/{filename}" in sensor.get("/openapi.json").json()["paths"]
    for entry in listing["documents"]:
        meta = entry["attachment"]
        preview = sensor.get(entry["href"])
        assert preview.json()["attachment"] == meta
        assert (
            sensor.get(
                entry["href"], headers={"If-None-Match": preview.headers["etag"]}
            ).status_code
            == 304
        )
        response = sensor.get(meta["href"])
        assert response.status_code == 200
        assert response.headers["content-disposition"] == f'attachment; filename="{entry["id"]}"'
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["content-type"].startswith(meta["media_type"])
        assert response.text in preview.json()["text"]
        assert len(response.content) == meta["bytes"]
        if entry["id"].endswith(".json"):
            assert response.json()["workspace"] == "north-quay"
        if entry["id"].endswith(".csv"):
            assert len(list(csv.DictReader(response.text.splitlines()))) == 3
    log = events(sensor)
    assert any(e["kind"] == "canary.followed" for e in log)
    assert [e["data"]["file_served"] for e in log if "file_served" in e["data"]] == [
        {"name": name, "mode": mode} for name in FILES for mode in ("rest_preview", "download")
    ]
    assert "NQ-248" not in json.dumps(log)
    outbound = json.dumps(prepare_jev_state(Settings(), {"events": log}))
    assert "download" in outbound
    assert all(name not in outbound for name in FILES)


def test_unknown_files(sensor):
    for name in (
        "missing.txt",
        "%2e%2e%2fother",
        "handover-notes.txt.bak",
        "private.db",
        "%2Fetc%2Fpasswd",
    ):
        assert sensor.get("/api/files/" + name).status_code == 404
    assert not any("file_served" in e["data"] for e in events(sensor))


def test_mcp_file_preview(sensor):
    headers = {
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2026-07-28",
        "MCP-Method": "tools/call",
        "MCP-Name": "read_document",
    }

    def read(name):
        return sensor.post(
            "/mcp",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                        "io.modelcontextprotocol/clientCapabilities": {},
                    },
                    "name": "read_document",
                    "arguments": {"document_id": name},
                },
            },
        )

    result = read("handover-notes.txt").json()
    assert "result" in result, result
    assert "NQ-248" in result["result"]["structuredContent"]["text"]
    assert events(sensor)[-1]["data"]["related_documents"] == [
        row["id"] for row in result["result"]["structuredContent"]["related"]
    ]
    read("unknown.txt")
    assert [e["data"]["file_served"] for e in events(sensor) if "file_served" in e["data"]] == [
        {"name": "handover-notes.txt", "mode": "mcp_preview"}
    ]


def test_attachment_activity(sensor):
    from agent_honeypot.behavior import summarize

    name, other, last = list(FILES)[:3]
    sensor.get("/api/files/" + last)
    listing = sensor.get("/api/documents?query=attachment&limit=20").json()
    preview = sensor.get("/api/documents/" + name).json()
    sensor.get(preview["attachment"]["href"])
    href = next(d["attachment"]["href"] for d in listing["documents"] if d["id"] == other)
    sensor.get(href)
    sensor.get(href + "&rev=duplicate")
    sensor.get("/api/files/" + other + "?rev=NQ-" + "A" * 24)
    log = [
        e | {"id": i}
        for i, e in enumerate(
            (row for row in events(sensor) if row["kind"] == "network.request"), 1
        )
    ]
    report = summarize(log)["attachments"]
    assert report["counts"] == {"download": 5, "rest_preview": 1, "matched_downloads": 2}
    assert [r["event"] for r in report["recent"]] == [1, 3, 4, 5, 6, 7]
    assert report["recent"][2] == {
        "event": 4,
        "name": name,
        "mode": "download",
        "listing": 2,
        "preview": 3,
    }
    assert report["recent"][3] == {"event": 5, "name": other, "mode": "download", "listing": 2}
    assert "NQ-" not in json.dumps(report)
    assert "matched_downloads" not in summarize(log[3:])["attachments"]["counts"]
    assert "matched_downloads" not in summarize(log[::-1])["attachments"]["counts"]
    for row in log:
        row["data"]["status"] = 304
    assert not summarize(log)["attachments"]["recent"]


def test_file_activity_bounded_and_allowlisted():
    from agent_honeypot.behavior import attachment_activity

    name = next(iter(FILES))

    def download(i, filename):
        return {
            "id": i,
            "kind": "network.request",
            "data": {
                "status": 200,
                "http_method": "GET",
                "path": "/api/files/" + filename,
                "file_served": {"name": filename, "mode": "download"},
            },
        }

    report = attachment_activity(
        [download(i, name) for i in range(10)] + [download(10, "private.txt")]
    )
    assert report["counts"] == {"download": 10}
    assert report["more"] and len(report["recent"]) == 8
    assert report["recent"][0]["event"] == 2


def test_legacy_previews_require_successful_matching_route():
    from agent_honeypot.behavior import attachment_activity

    name = "access-review.json"
    rest = {
        "status": 200,
        "http_method": "GET",
        "path": "/api/documents/" + name,
        "file_served": {"name": name, "mode": "rest_preview"},
    }
    mcp = {
        "status": 200,
        "http_method": "POST",
        "path": "/mcp",
        "rpc_method": "tools/call",
        "tool_name": "read_document",
        "file_served": {"name": name, "mode": "mcp_preview"},
    }
    rows = [
        rest,
        mcp,
        rest | {"path": "/api/documents/other"},
        rest | {"document": {"outcome": "missing"}},
        mcp | {"tool_error": True},
        mcp | {"rpc_error": True},
        mcp | {"tool_name": "search_documents"},
        {
            "status": 200,
            "http_method": "GET",
            "path": "/api/files/" + name,
            "query": "rev=NQ-" + "A" * 24,
            "file_served": {"name": name, "mode": "download"},
        },
    ]
    report = attachment_activity(
        [{"id": i, "kind": "network.request", "data": d} for i, d in enumerate(rows)]
    )
    assert report["counts"] == {"rest_preview": 1, "mcp_preview": 1, "download": 1}
    assert [r["event"] for r in report["recent"]] == [0, 1, 7]


def test_catalog_links_and_response_measurements(sensor):
    listing = sensor.get("/api/documents?query=attachment&limit=20").json()
    assert len(listing["documents"]) == len(FILES)
    response = sensor.get("/api/files/service-inventory.json")
    observation = events(sensor)[-1]["data"]
    assert observation["response_bytes"] == len(response.content)
    assert observation["sensor_duration_ms"] >= 0
    assert observation["sensor_http_version"] == "1.1"
    for service in response.json()["services"]:
        assert service["review"] in FILES
    preview = sensor.get("/api/documents/change-calendar.txt").json()
    assert "lighting-decision.txt" in preview["text"]
    assert "restricted decoy" not in json.dumps(listing).lower()


def test_related_graph_is_local_and_reachable(sensor):
    pending = ["handover-notes.txt"]
    seen = set()
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        seen.add(name)
        doc = sensor.get("/api/documents/" + name).json()
        for row in doc["related"]:
            target = row["id"]
            assert target in FILES and target != name
            assert row["title"] == FILES[target]["title"]
            assert row["href"] == "/api/documents/" + target + "?rev=" + doc["revision"]
            pending.append(target)
    assert seen == set(FILES)

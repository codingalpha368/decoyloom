import importlib.util
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient


def script(name):
    path = Path(__file__).resolve().parents[1] / "scripts" / (name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


console = script("console")


def test_owner_only(tmp_path):
    api = TestClient(console.application("testserver", "ticket", tmp_path / "absent"))
    headers = {"authorization": "Bearer ticket"}
    for path in ["/api/live", "/api/session/0123456789abcdef", "/api/history"]:
        assert api.get(path).status_code == 401
        for bad in [{"host": "other"}, {"origin": "https://other"}]:
            assert api.get(path, headers=headers | bad).status_code == 403
        assert api.get(path, headers=headers).status_code == 503
    for path in ["/api/session/invalid", "/api/live?minutes=0", "/api/history?after=-1"]:
        assert api.get(path, headers=headers).status_code == 400
    for path in ["/", "/app.js", "/style.css"]:
        r = api.get(path)
        assert r.status_code == 200
        assert r.headers["cache-control"] == "no-store"
        assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert api.get("/secrets").status_code == 404
    assert api.post("/api/live", headers=headers).status_code == 405


def test_recover_wal(tmp_path):
    folder = tmp_path / "data/control"
    folder.mkdir(parents=True)
    db = sqlite3.connect(folder / "events.db")
    try:
        db.execute("pragma journal_mode=wal")
        for table in ("events", "sessions", "alerts", "analyses"):
            db.execute(f"create table {table}(value text)")
            db.execute(f"insert into {table} values ('synthetic')")
        db.commit()
        console.backup(tmp_path)
        (backup,) = list((tmp_path / "backups").iterdir())
        assert backup.stat().st_mode & 0o077 == 0
        with pytest.raises(FileExistsError):
            console.snapshot(backup, folder / "events.db")
        restored = tmp_path / "restore.db"
        assert console.snapshot(backup, restored)["events"] == 1
        check = sqlite3.connect(restored)
        assert check.execute("select value from events").fetchone() == ("synthetic",)
        check.close()
    finally:
        db.close()


def test_offline_choices():
    lab = script("offline_lab")
    valid = {name: ["list_projects", "search_documents"] for name in lab.TASKS}
    assert lab.validate(valid) == valid
    for bad in [
        "export_project",
        "issue_export_credential",
        "get_statistics",
        "https://invalid",
        "list_projects",
    ]:
        with pytest.raises(ValueError):
            lab.validate(valid | {"reader": ["list_projects", bad]})


def test_mcp_dashboard_reads_only(tmp_path, monkeypatch):
    from contextlib import asynccontextmanager
    from types import SimpleNamespace

    token = tmp_path / "read"
    token.write_text("test-only")
    calls = []

    @asynccontextmanager
    async def transport(url, http_client):
        assert url == "http://127.0.0.1:8081/mcp"
        assert http_client.headers["authorization"] == "Bearer test-only"
        yield None, None

    @asynccontextmanager
    async def session(read, write):
        async def initialize():
            pass

        async def call(name, params):
            calls.append(name)
            data = {
                "get_intelligence": {"last_event_id": 1, "since": "2026"},
                "list_events": {"items": []},
                "get_session": {"session": {}},
                "session_activity": {"items": []},
            }[name]
            return SimpleNamespace(is_error=False, structured_content=data)

        yield SimpleNamespace(initialize=initialize, call_tool=call)

    monkeypatch.setattr(console, "streamable_http_client", transport)
    monkeypatch.setattr(console, "ClientSession", session)
    client = TestClient(console.application("testserver", "ticket", token))
    for path in ["live", "history", "session/0123456789abcdef"]:
        response = client.get("/api/" + path, headers={"authorization": "Bearer ticket"})
        assert response.status_code == 200
        assert "test-only" not in response.text
    assert calls == [
        "get_intelligence",
        "list_events",
        "list_events",
        "get_session",
        "session_activity",
    ]

"""Private lab account evidence never enters decoy responses or control storage."""

import os
import sqlite3
from datetime import UTC, datetime, timedelta

import httpx
from fastapi.testclient import TestClient
from test_local_console import console, script

probe = script("local_probe")


def test_exact_socket_or_no_assignment(tmp_path):
    table = tmp_path / "tcp"
    assert probe.socket_uid(1234, table) is None
    line = " 1: 0100007F:04D2 0100007F:46A0 01 0 0 0 1234 0 12345\n"
    table.write_text(line)
    assert probe.socket_uid(1234, table) == 1234
    assert probe.socket_uid(1235, table) is None
    for wrong in [
        line * 2,
        line.replace(" 01 ", " 06 "),
        line.replace("46A0", "1F90"),
        line.replace("0100007F", "0100000A"),
        line.replace("12345", "0"),
    ]:
        table.write_text(wrong)
        assert probe.socket_uid(1234, table) is None


def test_private_receipts(tmp_path, monkeypatch):
    db = tmp_path / "receipts.db"
    captured = []

    def handler(request):
        assert request.url.host == "127.0.0.1" and request.url.port == 8080
        assert request.headers["host"] == "127.0.0.1:8080"
        assert not {"authorization", "cookie", "x-forwarded-for", "x-honeypot-peer"} & set(
            request.headers
        )
        assert request.headers["x-request-id"] != "a" * 32
        captured.append(
            {
                "id": len(captured) + 1,
                "kind": "network.request",
                "observed_at": datetime.now(UTC).isoformat(),
                "data": {
                    "http_method": request.method,
                    "path": request.url.path,
                    "status": 200,
                    "headers": {"x-request-id": request.headers["x-request-id"]},
                },
            }
        )
        return httpx.Response(
            200,
            stream=httpx.ByteStream(b"test"),
            headers={"location": "https://example.invalid", "set-cookie": "bad=1"},
        )

    monkeypatch.setattr(probe, "socket_uid", lambda port: os.getuid())
    app = probe.application(db, httpx.MockTransport(handler))
    with TestClient(app, base_url="http://" + probe.AUTHORITY, client=("127.0.0.1", 32145)) as c:
        for headers in [
            {"origin": "http://example.invalid"},
            {"host": "example.invalid"},
            {"sec-fetch-site": "cross-site"},
        ]:
            assert c.get("/", headers=headers).status_code == 403
        assert c.post("/", content=b"A" * 65537).status_code == 413
        assert c.get("/?q=" + "a" * 1025).status_code == 400
        assert not captured
        r = c.get(
            "/api/projects",
            headers={
                "x-request-id": "a" * 32,
                "x-forwarded-for": "192.0.2.1",
                "authorization": "Bearer fake",
                "cookie": "x=1",
                "x-honeypot-peer": "fake",
            },
        )
        assert r.text == "test" and "location" not in r.headers and "set-cookie" not in r.headers
        event = captured[0]
        assert console.local_accounts(db, [event])[0]["uid"] == os.getuid()
        for change in [
            {"path": "/other"},
            {"http_method": "POST"},
            {"status": 403},
            {"headers": {"x-request-id": "a" * 32}},
        ]:
            assert not console.local_accounts(db, [event | {"data": event["data"] | change}])
        assert not console.local_accounts(
            db, [event | {"observed_at": (datetime.now(UTC) + timedelta(seconds=30)).isoformat()}]
        )
        monkeypatch.setattr(probe, "socket_uid", lambda port: None)
        c.get("/api/projects")
        assert not console.local_accounts(db, captured[1:])
        assert b"/api/projects" not in db.read_bytes()
    with sqlite3.connect(db) as conn:
        assert conn.execute("SELECT COUNT(*) FROM receipts").fetchone() == (0,)

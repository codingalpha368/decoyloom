"""Only failures known to precede a write can be retried unattended."""

import asyncio
import json
import sys
from contextlib import closing
from pathlib import Path

import httpx
import pytest
from test_local_console import script

from agent_honeypot import collectors
from agent_honeypot.cef_ledger import CefLedger
from agent_honeypot.xsiam import DeliveryLedger


@pytest.fixture
def forward(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    return script("forward_http")


@pytest.mark.parametrize("error", [httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout])
async def test_connection_outage_then_restart(tmp_path, forward, error):
    path = tmp_path / "http-events.db"
    sent = []

    def receive(req):
        if not sent:
            sent.append("down")
            raise error("not connected")
        sent.append(req.content)
        return httpx.Response(204)

    async with httpx.AsyncClient(transport=httpx.MockTransport(receive)) as client:
        sink = collectors.HTTPS(client, "https://logs.invalid")
        with closing(CefLedger(path)) as ledger:
            ledger.start(0)
            with pytest.raises(error):
                await forward.deliver(sink, ledger, 5, "test", "first")
            assert ledger.head()["status"] == "connect_failed"
            assert (
                script("console").forwarding_status(tmp_path, 5)["events"]["state"]
                == "connection failed"
            )
        with closing(CefLedger(path)) as ledger:
            ledger.start(100)
            assert ledger.cursor() == 0
            with pytest.raises(RuntimeError):
                await forward.deliver(sink, ledger, 5, "replacement", "wrong")
            await forward.deliver(sink, ledger, 5, "test", "first")
            # A crash after acceptance but before advance must not duplicate.
        with closing(CefLedger(path)) as ledger:
            await forward.deliver(sink, ledger, 5, "test", "first")
            ledger.advance(5)
            assert ledger.head() is None
    assert sent == ["down", b"first"]


async def test_uncertain_write_requires_current_operator_decision(tmp_path, forward):
    sent = []

    def receive(request):
        sent.append(request.content)
        raise httpx.ReadTimeout("response lost")

    with closing(CefLedger(tmp_path / "events.db")) as ledger:
        async with httpx.AsyncClient(transport=httpx.MockTransport(receive)) as client:
            sink = collectors.HTTPS(client, "https://logs.invalid/")
            ledger.start(2)
            with pytest.raises(httpx.ReadTimeout):
                await forward.deliver(sink, ledger, 3, "sensor:abc", "event")
            head = ledger.head()
            assert head["status"] == "needs_review"
            with pytest.raises(ValueError):
                ledger.resolve("stale", "received")
            with pytest.raises(RuntimeError):
                await forward.deliver(sink, ledger, 3, "sensor:abc", "event")
            with pytest.raises(RuntimeError):
                ledger.advance(4)
            ledger.resolve(head["attempt"], "retry")
            with pytest.raises(httpx.ReadTimeout):
                await forward.deliver(sink, ledger, 3, "sensor:abc", "event")
            with pytest.raises(ValueError):
                ledger.resolve(head["attempt"], "received")
            ledger.resolve(ledger.head()["attempt"], "received")
            assert ledger.cursor() == 3
            assert ledger.db.execute(
                "SELECT decision FROM decisions ORDER BY rowid"
            ).fetchall() == [("retry",), ("received",)]
    assert sent == [b"event", b"event"]


def test_recovery_command_handles_legacy_inflight(tmp_path, monkeypatch, capsys):
    module = script("cef_recovery")
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    path = tmp_path / ".local/share/north-quay/receivers/one/http-alerts.db"
    args = ["cef_recovery", "alerts", "--receiver", "one"]
    monkeypatch.setattr(sys, "argv", args)
    with closing(DeliveryLedger(path)) as ledger:
        ledger.prepare(11, {"correlation_id": "known"})
        with pytest.raises(BlockingIOError):
            module.main()
    module.main()
    item = json.loads(capsys.readouterr().out)["pending"]
    assert item["status"] == "sending" and item["correlation_id"] == "known"
    monkeypatch.setattr(
        sys, "argv", args + ["--attempt", item["attempt"], "--decision", "received"]
    )
    module.main()
    result = json.loads(capsys.readouterr().out)
    assert result["cursor"] == 11 and result["decisions"] == 1 and result["pending"] is None
    with pytest.raises(ValueError):
        module.main()


async def test_syslog_timeout_before_and_after_write(tmp_path, forward, monkeypatch):
    class Socket:
        def is_closing(self):
            return False

        def at_eof(self):
            return False

        def write(self, frame):
            assert b"CEF:0|" in frame

        async def drain(self):
            raise TimeoutError

    attempts = []

    async def open_socket(*args, **kwargs):
        attempts.append(1)
        if len(attempts) == 1:
            raise ConnectionRefusedError
        return Socket(), Socket()

    monkeypatch.setattr(asyncio, "open_connection", open_socket)
    async with collectors.receiver("syslog+tls://localhost", None, {}) as stream:
        with closing(CefLedger(tmp_path / "test.db")) as ledger:
            for status in ("connect_failed", "needs_review"):
                with pytest.raises(OSError):
                    await forward.deliver(stream, ledger, 1, "evt", "CEF:0|a|b|1|c|d|8|msg=test")
                assert ledger.head()["status"] == status
            stream.writer = None


async def test_follow_backoff_caps_and_resets(forward, tmp_path, monkeypatch):
    from contextlib import asynccontextmanager

    secrets = tmp_path / "secrets"
    secrets.mkdir()
    (secrets / "read_token").write_text("local-only")
    monkeypatch.setattr(forward, "HOME", tmp_path)
    monkeypatch.setattr(sys, "argv", ["forward_http", "--send", "--follow", "--after", "0"])
    sleeps = []

    @asynccontextmanager
    async def open_sink(name, folder):
        yield object(), "https://unit.invalid/"

    class Done(Exception):
        pass

    async def fake_batch(*args):
        if len(sleeps) == 10:
            raise Done
        if len(sleeps) != 8:
            raise httpx.ConnectError("unavailable")
        return False

    async def wait(seconds):
        sleeps.append(seconds)

    monkeypatch.setattr(forward, "batch", fake_batch)
    monkeypatch.setattr(forward, "open_collector", open_sink)
    monkeypatch.setattr(asyncio, "sleep", wait)
    with pytest.raises(Done):
        await forward.main()
    assert sleeps == [1, 2, 4, 8, 16, 32, 60, 60, 1, 1]


def test_upgrade_blocks_skipping_inflight(tmp_path):
    path = tmp_path / "previous.db"
    with closing(DeliveryLedger(path)) as old:
        old.prepare(9, {"correlation_id": "abc"})
    with closing(CefLedger(path)) as new:
        with pytest.raises(RuntimeError):
            new.start(9)
        assert new.cursor() == 0
        new.start(8)
        assert new.cursor() == 8 and new.head()["status"] == "sending"

"""Loss visibility across retention, database replacement and receiver restarts."""

from contextlib import closing
from pathlib import Path

import httpx
import pytest
from test_local_console import script
from test_store_capacity import benchmark

from agent_honeypot.cef_ledger import CefLedger
from agent_honeypot.config import Settings
from agent_honeypot.store import Store


@pytest.fixture
def control(tmp_path):
    with closing(Store(Settings(db_path=str(tmp_path / "control.db")))) as store:
        yield store


@pytest.mark.parametrize("stream", ["events", "alerts"])
async def test_empty_to_expired_blocks_before_send(control, tmp_path, monkeypatch, stream):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    forward = script("forward_http")
    path = tmp_path / f"http-{stream}.db"

    def page(req):
        assert req.url.path == "/v1/" + stream
        return httpx.Response(200, json=control.page(stream))

    async with httpx.AsyncClient(
        base_url="http://127.0.0.1", transport=httpx.MockTransport(page)
    ) as client:

        async def poll(ledger):
            if stream == "events":
                return await forward.events_batch(client, object(), ledger, 0)
            return await forward.batch(client, object(), ledger, tmp_path / "unused", 0, {"high"})

        with closing(CefLedger(path)) as ledger:
            ledger.start(0)
            await poll(ledger)
        control.add_event(benchmark.observation(6))
        with control.db:
            control.db.execute("DELETE FROM events")
        assert control.page(stream)["oldest_available_id"] is None
        for _ in range(2):
            with closing(CefLedger(path)) as ledger:
                ledger.start(10)
                with pytest.raises(RuntimeError, match="retention gap"):
                    await poll(ledger)
                assert ledger.head() is None and ledger.cursor() == 0
                assert ledger.continuity()["deleted"] == 1
            state = script("console").forwarding_status(tmp_path, 0)[stream]
            assert state["state"] == "retention gap" and state["last_deleted"] == 1
            assert state["detected_at"]


def test_new_subscription_then_backlog_and_interior_gap(control, tmp_path):
    for i in range(8):
        control.add_event(benchmark.observation(i))
    with control.db:
        control.db.execute("DELETE FROM events WHERE id<=3")
    with closing(CefLedger(tmp_path / "stream.db")) as ledger:
        ledger.start(0)
        ledger.check_page(control.page("events"))
        assert ledger.continuity()["baseline"] == 3
        ledger.advance(4)
        with control.db:
            control.db.execute("DELETE FROM events WHERE id=4")
        ledger.check_page(control.page("events", after_id=4))
        with control.db:
            control.db.execute("DELETE FROM events WHERE id=7")
        page = control.page("events", after_id=4)
        assert page["oldest_available_id"] == 5 and page["cursor_expired"]
        with pytest.raises(RuntimeError, match="retention gap"):
            ledger.check_page(page)
        assert ledger.cursor() == 4


def test_source_replacement_downgrade_and_restart(control, tmp_path):
    control.add_event(benchmark.observation(0))
    with closing(CefLedger(tmp_path / "stream.db")) as ledger:
        ledger.start(0)
        ledger.check_page(control.page("events"))
        with closing(Store(Settings(db_path=str(tmp_path / "other.db")))) as other:
            other.add_event(benchmark.observation(0))
            with pytest.raises(RuntimeError, match="source changed"):
                ledger.check_page(other.page("events"))
        with pytest.raises(RuntimeError, match="history unavailable"):
            ledger.check_page({"cursor_expired": False})
        with closing(Store(control.settings)) as reopened:
            ledger.check_page(reopened.page("events"))
            assert ledger.continuity()["problem"] is None
        page = control.page("events")
        page["continuity"]["last_assigned"] = 0
        with pytest.raises(RuntimeError, match="source rewound"):
            ledger.check_page(page)
        assert ledger.cursor() == 0


def test_legacy_empty_alert_stream_and_rollback(control):
    for i in (6, 14):
        control.add_event(benchmark.observation(i))
    control.db.execute("DELETE FROM events")
    assert control.page("alerts", after_id=1)["cursor_expired"]
    control.db.rollback()
    assert not control.page("alerts", after_id=1)["cursor_expired"]
    with control.db:
        control.db.execute("DELETE FROM events")
        control.db.execute("DROP TABLE stream_history")
    with closing(Store(control.settings)) as upgraded:
        assert upgraded.page("alerts", after_id=1)["cursor_expired"]
        assert upgraded.page("events", after_id=1)["cursor_expired"]


def test_stopped_receiver_inspection(control, tmp_path, monkeypatch, capsys):
    import json
    import sys

    module = script("cef_recovery")
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr(sys, "argv", ["cef_recovery", "events", "--receiver", "archive"])
    path = tmp_path / ".local/share/north-quay/receivers/archive/http-events.db"
    with closing(CefLedger(path)) as ledger:
        ledger.start(0)
        ledger.check_page(control.page("events"))
        control.add_event(benchmark.observation(0))
        with control.db:
            control.db.execute("DELETE FROM events")
        with pytest.raises(RuntimeError, match="retention gap"):
            ledger.check_page(control.page("events"))
    module.main()
    status = json.loads(capsys.readouterr().out)
    assert status["cursor"] == 0 and status["pending"] is None
    assert status["continuity"]["problem"] == "retention gap"
    assert status["continuity"]["deleted"] == 1
    assert "source_id" not in json.dumps(status)

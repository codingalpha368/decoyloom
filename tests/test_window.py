"""Regression checks for exact rolling windows and investigation ordering."""

from contextlib import closing
from datetime import UTC, datetime, timedelta

import pytest
from test_store_capacity import benchmark

from agent_honeypot import delivery, store
from agent_honeypot.config import Settings
from agent_honeypot.outbox import Outbox


@pytest.fixture
def db(tmp_path):
    settings = Settings(db_path=str(tmp_path / "events.db"), spool_path=str(tmp_path / "sensor.db"))
    with closing(store.Store(settings)) as control:
        yield control


def test_exact_boundary_and_clock_reversal(db, monkeypatch):
    stamp = datetime.now(UTC)

    class Clock(datetime):
        instant = stamp

        @classmethod
        def now(cls, tz):
            return cls.instant

    monkeypatch.setattr(store, "datetime", Clock)
    db.add_event(benchmark.observation(6) | {"observed_at": stamp.isoformat()})
    first = db.intelligence(1)
    first["rules"].clear()
    first["investigations"][0]["reuse"] = False
    Clock.instant += timedelta(minutes=1)
    with monkeypatch.context() as m:
        m.setattr(db, "_window_counts", lambda _: pytest.fail("unnecessary recomputation"))
        current = db.intelligence(1)
        assert current["rules"] and current["investigations"][0]["reuse"]
        assert current["since"] == stamp.isoformat()
    Clock.instant += timedelta(microseconds=1)
    expired = db.intelligence(1)
    assert expired["events"] == 0 and not expired["rules"] and not expired["investigations"]
    assert db.intelligence(2)["events"] == 1
    Clock.instant -= timedelta(seconds=1)
    assert db.intelligence(1)["events"] == 1


def test_other_writer_and_rollback(db):
    assert db.intelligence()["events"] == 0
    with closing(store.Store(db.settings)) as other:
        other.add_event(benchmark.observation(1))
    assert db.intelligence()["events"] == 1
    db.db.execute("DELETE FROM events")
    assert db.intelligence()["events"] == 0
    db.db.rollback()
    assert db.intelligence()["events"] == 1
    db.add_event(benchmark.observation(2))
    assert db.intelligence()["events"] == 2


def test_health_still_ages(db, monkeypatch):
    with closing(Outbox(db.settings)) as box:
        snapshot = delivery.DeliveryReport(**box.snapshot())
    instant = datetime.now(UTC)
    with db.db:
        delivery.record(db.db, snapshot, instant.isoformat())
    assert db.intelligence()["delivery"]["sensors"][0]["status"] == "current"

    class Later(datetime):
        @classmethod
        def now(cls, tz):
            return instant + timedelta(seconds=delivery.STALE_SECONDS + 1)

    monkeypatch.setattr(store, "datetime", Later)
    assert db.intelligence()["delivery"]["sensors"][0]["status"] == "stale"


def test_recent_matches_full_aggregation_with_ties_and_late_arrivals(db):
    stamp = datetime.now(UTC) - timedelta(minutes=2)
    for i in reversed(range(96)):
        db.add_event(benchmark.observation(i) | {"observed_at": stamp.isoformat()})
    for i in range(32):
        event = benchmark.observation(0)
        event.update(event_uid=f"busy-{i}", request_id=f"busy-{i}")
        db.add_event(event)
    for minutes in (1, 60):
        result = db.intelligence(minutes)
        reference = db.db.execute(
            "SELECT session_id,address,max(observed) latest,count(*) observations,"
            "sum(request) requests,max(action='Synthetic credential reused') reuse "
            "FROM investigation_events WHERE observed>=? GROUP BY session_id "
            "ORDER BY latest DESC,session_id LIMIT 6",
            (result["since"],),
        )
        cards = [
            {k: v for k, v in item.items() if k != "history"} for item in result["investigations"]
        ]
        assert cards == [dict(row) for row in reference]

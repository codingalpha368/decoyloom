"""Retention, fallback correlation and synthetic benchmark regression tests."""

from contextlib import closing

import pytest
from test_local_console import script

from agent_honeypot.config import Settings
from agent_honeypot.store import Store

benchmark = script("benchmark_store")


def test_synthetic_rollover_reopen_and_cleanup(tmp_path):
    result = benchmark.run(tmp_path, 128, 32)
    assert result["retained"]["events"] == 128
    assert result["retained"]["sessions"] == 16
    assert result["retained"]["alerts"] == 64
    assert result["integrity"] == "passed"
    assert result["bytes_per_retained_event"] > 0
    assert result["rollover"]["p99_ms"] >= result["rollover"]["p50_ms"]
    assert list(tmp_path.iterdir()) == []


def test_reject_unsafe_size_before_creating_database(tmp_path):
    with pytest.raises(ValueError):
        benchmark.run(tmp_path, 100001, 1)
    assert list(tmp_path.iterdir()) == []


def test_partial_eviction_and_last_event_release(tmp_path):
    with closing(Store(Settings(db_path=str(tmp_path / "events.db"), max_events=100))) as store:
        for i in range(101):
            store.add_event(benchmark.observation(i))
        first = store.get_event(2)["session_id"]
        other = store.get_event(9)["session_id"]
        assert store.get_event(1) is None
        assert store.get_session(first)["investigation"]["observations"] == 7
        for i in range(101, 108):
            store.add_event(benchmark.observation(i))
        assert store.get_session(first) is None
        assert store.get_session(other)["investigation"]["observations"] == 8
        assert store.page("alerts", session_id=first)["items"] == []
        assert store.db.execute("PRAGMA foreign_key_check").fetchall() == []


def test_legacy_age_fallback_and_delayed_delivery(tmp_path):
    with closing(Store(Settings(db_path=str(tmp_path / "events.db")))) as store:
        old = "2000-01-01T00:00:00+00:00"
        legacy = store.add_event(benchmark.observation(0))
        sid = store.get_event(legacy)["session_id"]
        store.db.execute(
            "UPDATE events SET ingested_at=NULL,observed_at=? WHERE id=?", (old, legacy)
        )
        fresh = store.add_event(benchmark.observation(8) | {"observed_at": old})
        assert store.get_event(legacy) is None
        assert store.get_event(fresh)
        assert store.get_session(sid) is None


def test_request_fallback_checks_sensor_and_peer(tmp_path):
    with closing(Store(Settings(db_path=str(tmp_path / "events.db")))) as store:
        original = benchmark.observation(0)
        first = store.get_event(store.add_event(original))
        for i, changes in enumerate(({}, {"source_ip": "192.0.2.11"}, {"sensor_id": "other"}), 1):
            side = original | {"event_uid": str(i), "data": {}, "kind": "canary.issued"} | changes
            added = store.get_event(store.add_event(side))
            assert (added["fingerprint"] == first["fingerprint"]) == (not changes)


def test_delete_plan_avoids_full_history_and_alert_scans(tmp_path):
    with closing(Store(Settings(db_path=str(tmp_path / "events.db")))) as store:
        plan = store.db.execute(
            "EXPLAIN QUERY PLAN DELETE FROM events WHERE coalesce(ingested_at, observed_at) < ?",
            ("2025",),
        )
        details = " ".join(row[-1] for row in plan)
        assert "events_expiry" in details and "alerts_event" in details


def test_reopen_repairs_legacy_orphans_and_preserves_live_history(tmp_path):
    settings = Settings(db_path=str(tmp_path / "legacy.db"))
    with closing(Store(settings)) as store:
        stale = store.get_event(store.add_event(benchmark.observation(0)))["session_id"]
        live = store.get_event(store.add_event(benchmark.observation(8)))["session_id"]
        with store.db:
            store.db.execute("DROP TRIGGER prune_empty_session")
            store.db.execute("DROP INDEX events_expiry")
            store.db.execute("DELETE FROM events WHERE session_id=?", (stale,))
        assert store.stats()["sessions"] == 2

    with closing(Store(settings)) as reopened:
        assert reopened.stats()["sessions"] == 1
        assert reopened.get_session(stale) is None
        assert reopened.get_session(live)["investigation"]["observations"] == 1
        with reopened.db:
            reopened.db.execute("DELETE FROM events WHERE session_id=?", (live,))
        assert reopened.stats()["sessions"] == 0

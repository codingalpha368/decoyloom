"""Private, fixed-cardinality monitoring. Never use observed values as labels."""

from collections import Counter
from datetime import UTC, datetime

from . import delivery


def render_metrics(store, retries=()):
    lines = []

    def gauge(name, description, value):
        key = "decoyloom_" + name
        lines.extend([f"# HELP {key} {description}", f"# TYPE {key} gauge", f"{key} {value}"])

    with store.lock:
        db = store.db
        sensors = delivery.summary(db, datetime.now(UTC), store.settings.retention_days)["sensors"]
        for table in ("events", "sessions", "alerts"):
            count = db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
            gauge("retained_" + table, f"Number of retained {table}.", count)
        gauge(
            "worker_retries_buffered",
            "Control worker retries retained since startup, capped at 32.",
            len(retries),
        )
        pending, overdue = db.execute(
            "SELECT count(*), count(*) FILTER (WHERE julianday(queued)<julianday('now','-5 minutes')) "
            "FROM agent_jobs WHERE report IS NULL"
        ).fetchone()
        gauge("investigations_pending", "Investigation jobs without a report.", pending)
        gauge("investigations_overdue", "Investigation jobs pending over five minutes.", overdue)
        lag = db.execute(
            "SELECT max((julianday(ingested_at)-julianday(observed_at))*86400000) "
            "FROM (SELECT ingested_at, observed_at FROM events ORDER BY id DESC LIMIT 256)"
        ).fetchone()[0]
        gauge(
            "delivery_lag_max_ms",
            "Maximum observed to ingest lag over the latest 256 records, including clock skew.",
            max(0, round(lag or 0)),
        )
        gauge("event_limit", "Configured event retention limit.", store.settings.max_events)
        for stream, deleted in db.execute(
            "SELECT stream,last_deleted FROM stream_history ORDER BY stream"
        ):
            if stream in ("events", "alerts"):
                gauge(stream + "_highest_deleted_id", f"Highest deleted ID for {stream}.", deleted)
        size = (
            db.execute("PRAGMA page_size").fetchone()[0]
            * db.execute("PRAGMA page_count").fetchone()[0]
        )
        gauge("database_bytes", "Logical SQLite size excluding WAL and shared memory.", size)
    states = Counter(s["status"] for s in sensors)
    gauge("sensors", "Sensors with a delivery report in retention.", len(sensors))
    for state in ("current", "stale", "degraded", "backlog"):
        gauge("sensors_" + state, f"Sensors with delivery state {state}.", states[state])
    gauge(
        "oldest_report_age_seconds",
        "Oldest retained delivery report age, zero without reports.",
        max((s["age_seconds"] for s in sensors), default=0),
    )
    gauge(
        "max_pending_events",
        "Largest last reported queue across sensors.",
        max((s["pending"] for s in sensors), default=0),
    )
    gauge("queue_limit", "Maximum pending events per sensor.", delivery.OUTBOX_LIMIT)
    for field in ("pending", "quarantined", "overflow"):
        gauge(
            "reported_" + field + "_events",
            f"Sum of last reported {field} counts across retained sensors.",
            sum(s[field] for s in sensors),
        )
    return "\n".join(lines) + "\n"

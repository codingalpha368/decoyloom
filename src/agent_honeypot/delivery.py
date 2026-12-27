"""Private outbox health summaries. Freshness uses the receiver's clock."""

from datetime import datetime, timedelta
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

REPORT_SECONDS = 15
STALE_SECONDS = REPORT_SECONDS * 3
MAX_SENSORS = 64
OUTBOX_LIMIT = 10_000

SCHEMA = """
CREATE TABLE IF NOT EXISTS sensor_delivery(
    sensor_id TEXT PRIMARY KEY, received_at TEXT NOT NULL,
    pending INTEGER NOT NULL, quarantined INTEGER NOT NULL,
    overflow INTEGER NOT NULL, sequence INTEGER NOT NULL,
    failed INTEGER NOT NULL
);
"""


class DeliveryReport(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    report: Literal["delivery.v1"]
    sensor_id: str = Field(min_length=1, max_length=80)
    pending: int = Field(ge=0, le=OUTBOX_LIMIT)
    quarantined: int = Field(ge=0, le=1000)
    overflow: int = Field(ge=0, le=2**63 - 1)
    sequence: int = Field(ge=0, le=2**63 - 1)
    failed: bool


def record(db, report, received_at):
    db.execute(
        "INSERT INTO sensor_delivery VALUES(?,?,?,?,?,?,?) "
        "ON CONFLICT(sensor_id) DO UPDATE SET received_at=excluded.received_at,"
        "pending=excluded.pending,quarantined=excluded.quarantined,overflow=excluded.overflow,"
        "sequence=excluded.sequence,failed=excluded.failed",
        (
            report.sensor_id,
            received_at,
            report.pending,
            report.quarantined,
            report.overflow,
            report.sequence,
            report.failed,
        ),
    )
    db.execute(
        "DELETE FROM sensor_delivery WHERE sensor_id IN "
        "(SELECT sensor_id FROM sensor_delivery ORDER BY received_at DESC LIMIT -1 OFFSET ?)",
        (MAX_SENSORS,),
    )


def summary(db, current, retention_days):
    sensors = []
    for row in db.execute("SELECT * FROM sensor_delivery ORDER BY sensor_id"):
        age = (current - datetime.fromisoformat(row["received_at"])).total_seconds()
        if age > timedelta(days=retention_days).total_seconds():
            continue
        if age < 0 or age >= STALE_SECONDS:
            status = "stale"
        elif row["failed"] or row["pending"] >= OUTBOX_LIMIT:
            status = "degraded"
        elif row["pending"]:
            status = "backlog"
        else:
            status = "current"
        sensors.append({**dict(row), "age_seconds": max(0, int(age)), "status": status})
    return {"sensors": sensors, "stale_seconds": STALE_SECONDS, "queue_limit": OUTBOX_LIMIT}

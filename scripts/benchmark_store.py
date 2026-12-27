"""Measure the local control store under synthetic steady-state retention pressure."""

import argparse
import json
import math
import sqlite3
import tempfile
import time
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

from agent_honeypot.config import Settings
from agent_honeypot.store import Store


def observation(index):
    client, step = divmod(index, 8)
    kind = (
        "network.request",
        "network.request",
        "network.request",
        "network.request",
        "canary.issued",
        "network.request",
        "canary.reused",
        "network.request",
    )[step]
    data = {"fingerprint": f"{client:032x}"}
    if kind == "network.request":
        data.update(
            path="/mcp",
            http_method="POST",
            status=200,
            body_bytes=168,
            response_bytes=512,
            headers={"user-agent": "synthetic-lab", "accept-language": "en"},
            rpc_method={0: "server/discover", 1: "tools/list"}.get(step, "tools/call"),
        )
        if step >= 2:
            data["tool_name"] = {
                2: "search_documents",
                3: "read_document",
                5: "issue_export_credential",
                7: "export_project",
            }[step]
        if step == 3:
            data["file_served"] = {"name": "access-review.json", "mode": "mcp_preview"}
    else:
        data["canary_id"] = f"{client:016x}"
    return {
        "sensor_id": "capacity-lab",
        "event_uid": f"{index:032x}",
        "source_ip": f"192.0.2.{client % 250 + 1}",
        "kind": kind,
        "request_id": f"{index + (step in (4, 6)):032x}",
        "observed_at": datetime.now(UTC).isoformat(),
        "data": data,
    }


def timings(samples):
    ordered = sorted(samples)
    return {
        f"p{p}_ms": round(ordered[math.ceil(p * len(ordered) / 100) - 1], 3) for p in (50, 95, 99)
    }


def measure(store, start, count):
    latencies = []
    begin = time.perf_counter()
    for i in range(start, start + count):
        event = observation(i)
        tick = time.perf_counter()
        eid = store.add_event(event)
        latencies.append((time.perf_counter() - tick) * 1000)
        if eid != i + 1:
            raise RuntimeError("Missing or repeated event ID")
    duration = time.perf_counter() - begin
    return {
        "writes": count,
        "seconds": round(duration, 3),
        "events_per_second": round(count / duration, 1),
        **timings(latencies),
    }


def run(parent, capacity, rollover):
    if not (100 <= capacity <= 100000 and 1 <= rollover <= 100000):
        raise ValueError("Use 100–100000 retained events and 1–100000 rollover writes")
    with tempfile.TemporaryDirectory(dir=parent) as tmp:
        path = Path(tmp) / "synthetic.db"
        settings = Settings(db_path=str(path), max_events=capacity)
        with closing(Store(settings)) as store:
            fill = measure(store, 0, capacity)
            roll = measure(store, capacity, rollover)
            stats = store.stats()
            if (
                stats["events"] != capacity
                or store.get_event(rollover)
                or not store.get_event(rollover + 1)
            ):
                raise RuntimeError("Unexpected retained event range")
            files = {p.name: p.stat().st_size for p in path.parent.iterdir() if p.is_file()}
            logical = (
                store.db.execute("PRAGMA page_size").fetchone()[0]
                * store.db.execute("PRAGMA page_count").fetchone()[0]
            )
            reads, repeated = [], []
            for _ in range(10):
                store._window = None
                tick = time.perf_counter()
                store.intelligence()
                reads.append((time.perf_counter() - tick) * 1000)
                tick = time.perf_counter()
                store.intelligence()
                repeated.append((time.perf_counter() - tick) * 1000)
        start = time.perf_counter()
        with closing(Store(settings)) as reopened:
            startup = time.perf_counter() - start
            if (
                reopened.stats() != stats
                or reopened.db.execute("PRAGMA foreign_key_check").fetchone()
            ):
                raise RuntimeError("Restart integrity check failed")
            if reopened.db.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise RuntimeError("Database check failed")
            if reopened.db.execute(
                "SELECT 1 FROM sessions s WHERE NOT EXISTS (SELECT 1 FROM events e WHERE e.session_id=s.id) LIMIT 1"
            ).fetchone():
                raise RuntimeError("Orphan session")
        return {
            "sqlite": sqlite3.sqlite_version,
            "capacity": capacity,
            "fill": fill,
            "rollover": roll,
            "intelligence": timings(reads),
            "intelligence_repeat": timings(repeated),
            "restart_ms": round(startup * 1000, 3),
            "bytes_per_retained_event": round(logical / capacity, 1),
            "files_bytes": files,
            "retained": stats,
            "integrity": "passed",
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--directory", type=Path, default=Path.cwd(), help="Parent for the disposable database"
    )
    parser.add_argument("--capacity", type=int, default=10000)
    parser.add_argument("--rollover", type=int, default=1000)
    args = parser.parse_args()
    print(json.dumps(run(args.directory, args.capacity, args.rollover), indent=2))

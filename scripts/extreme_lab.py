"""Private VLAN exercise. Observe recent decoy visits without sending traffic to clients."""

import argparse
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import subprocess
import tempfile
import time
from contextlib import closing
from datetime import datetime
from pathlib import Path

import httpx

from decoyloom.paths import workstation_home

HOME = workstation_home()
WINDOW = 15
LIFETIME = 86400
LIMIT = 4096
SCHEMA = """
CREATE TABLE IF NOT EXISTS sightings (
    uid TEXT PRIMARY KEY, event_id INTEGER NOT NULL, session_id TEXT NOT NULL,
    observed REAL NOT NULL, state TEXT NOT NULL, tag TEXT, local_bit INTEGER);
CREATE INDEX IF NOT EXISTS sighting_tag ON sightings(tag, observed);
CREATE INDEX IF NOT EXISTS sighting_time ON sightings(observed);
CREATE TABLE IF NOT EXISTS status (id INTEGER PRIMARY KEY, checked REAL, state TEXT);
"""


def inspect_cache(interface, device):
    # Both commands only dump kernel state. No neighbor discovery requests.
    def read(*args):
        return json.loads(
            subprocess.check_output(
                ["/usr/bin/ip", "-j", "-4", *args, "dev", interface],
                timeout=2,
                stderr=subprocess.DEVNULL,
            )
        )

    routes = read("route", "show")
    if not any(
        r.get("dst") == str(device.network)
        and r.get("scope") == "link"
        and r.get("prefsrc") == str(device.ip)
        for r in routes
    ):
        raise ValueError("Approved network is absent")
    gateways = {r["gateway"] for r in routes if "gateway" in r}
    return read("neigh", "show"), gateways


def identify(ip, neighbors, gateways, key, scope):
    rows = [row for row in neighbors if row.get("dst") == ip]
    if len(rows) != 1 or ip in gateways:
        return "unresolved", None, None
    row = rows[0]
    mac = str(row.get("lladdr", "")).lower()
    if row.get("state") != ["REACHABLE"]:
        return "unconfirmed", None, None
    if not re.fullmatch(r"[a-f0-9]{2}(:[a-f0-9]{2}){5}", mac) or mac == "00:00:00:00:00:00":
        return "unresolved", None, None
    flags = int(mac[:2], 16)
    if flags & 1 or any(
        other.get("dst") != ip and str(other.get("lladdr", "")).lower() == mac
        for other in neighbors
    ):
        return "ambiguous", None, None
    tag = hmac.new(key, (scope + "|" + mac).encode(), hashlib.sha256).hexdigest()
    return "reachable", tag, int(bool(flags & 2))


def observe(db, events, device, interface, sensor, key, now, lookup=inspect_cache, retries=None):
    pending = []
    waiting = list(retries.values()) if retries is not None else []
    if retries is not None:
        retries.clear()
    for event in waiting + events:
        if (
            event["kind"] not in ("network.request", "request.rejected")
            or event["sensor_id"] != sensor
        ):
            continue
        ip = ipaddress.ip_address(event["source_ip"])
        if ip not in device.network or ip in (
            device.ip,
            device.network.network_address,
            device.network.broadcast_address,
        ):
            continue
        when = datetime.fromisoformat(event["observed_at"]).timestamp()
        if 0 <= now - when <= WINDOW:
            pending.append((event, when))
    if not pending:
        return
    neighbors, gateways = lookup(interface, device)
    scope = f"{sensor}|{interface}|{device.network}"
    for event, when in pending:
        evidence = identify(event["source_ip"], neighbors, gateways, key, scope)
        # A first response can find the kernel entry still in DELAY. Recheck
        # only that same mapping in memory, never initiate a probe.
        if retries is not None:
            rows = [r for r in neighbors if r.get("dst") == event["source_ip"]]
            current = rows[0].get("lladdr") if len(rows) == 1 else None
            if "_expected" in event and current != event["_expected"]:
                evidence = ("ambiguous", None, None)
            elif evidence[0] == "unconfirmed" and current and now - when < WINDOW - 2:
                retry = {
                    k: event[k]
                    for k in (
                        "kind",
                        "sensor_id",
                        "source_ip",
                        "event_uid",
                        "id",
                        "observed_at",
                        "session_id",
                    )
                }
                retries[event["event_uid"]] = {**retry, "_expected": current}
        db.execute(
            "INSERT INTO sightings VALUES(?,?,?,?,?,?,?) ON CONFLICT(uid) DO UPDATE SET "
            "state=excluded.state,tag=excluded.tag,local_bit=excluded.local_bit "
            "WHERE sightings.state='unconfirmed' AND sightings.event_id=excluded.event_id",
            (event["event_uid"], event["id"], event["session_id"], when, *evidence),
        )


def maintain(db, now, state):
    db.execute("DELETE FROM sightings WHERE observed<?", (now - LIFETIME,))
    db.execute(
        "DELETE FROM sightings WHERE uid IN (SELECT uid FROM sightings ORDER BY observed DESC,event_id DESC LIMIT -1 OFFSET ?)",
        (LIMIT,),
    )
    db.execute("INSERT OR REPLACE INTO status VALUES(1,?,?)", (now, state))


def publish(db, directory, sensor, now):
    """Export only grouped event references. No addresses, tags or credential material."""
    if not directory.is_dir():
        return
    if (
        directory.is_symlink()
        or directory.stat().st_mode & 0o077
        or directory.stat().st_uid != os.getuid()
    ):
        raise ValueError("Private observer directory required")
    groups = {}
    for uid, eid, tag in db.execute(
        "SELECT uid,event_id,tag FROM sightings WHERE state='reachable' AND tag IS NOT NULL "
        "AND observed BETWEEN ? AND ? ORDER BY observed DESC,event_id DESC LIMIT ?",
        (now - LIFETIME, now, LIMIT),
    ):
        groups.setdefault(tag, []).append([eid, uid])
    with tempfile.NamedTemporaryFile(mode="w", dir=directory, delete=False) as out:
        try:
            json.dump({"sensor": sensor, "groups": list(groups.values())}, out)
            out.flush()
            os.replace(out.name, directory / "groups.json")
        finally:
            Path(out.name).unlink(missing_ok=True)


def run(device, interface, sensor):
    os.umask(0o077)
    if HOME.stat().st_mode & 0o077 or HOME.stat().st_uid != os.getuid():
        raise SystemExit("Private owner directory required")
    inspect_cache(interface, device)
    keyfile = HOME / "secrets" / "lab_memory"
    if not keyfile.exists():
        with keyfile.open("xb") as f:
            f.write(secrets.token_bytes(32))
    key = keyfile.read_bytes()
    if len(key) != 32:
        raise SystemExit("Invalid local memory key")
    headers = {"Authorization": "Bearer " + (HOME / "secrets/read_token").read_text().strip()}
    with (
        closing(sqlite3.connect(HOME / "extreme.db")) as db,
        httpx.Client(
            base_url="http://127.0.0.1:8081",
            headers=headers,
            trust_env=False,
            follow_redirects=False,
            timeout=4,
        ) as owner,
    ):
        db.executescript(SCHEMA)
        cursor = None
        retries = {}
        published = 0
        while True:
            state = "active"
            try:
                if cursor is None:
                    cursor = owner.get("/v1/stats").raise_for_status().json()["last_event_id"] or 0
                page = (
                    owner.get("/v1/events", params={"after_id": cursor, "limit": 100})
                    .raise_for_status()
                    .json()
                )
                with db:
                    observe(
                        db,
                        page["items"],
                        device,
                        interface,
                        sensor,
                        key,
                        time.time(),
                        retries=retries,
                    )
                cursor = page["next_after_id"]
            except (OSError, ValueError, KeyError, subprocess.SubprocessError, httpx.HTTPError):
                state = "unavailable"
            with db:
                maintain(db, time.time(), state)
            if state == "active" and (page["items"] or retries or time.time() - published >= 10):
                try:
                    publish(db, HOME / "observer", sensor, time.time())
                    published = time.time()
                except (OSError, ValueError, sqlite3.Error):
                    with db:
                        maintain(db, time.time(), "unavailable")
            time.sleep(2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--interface", required=True)
    parser.add_argument("--address", type=ipaddress.IPv4Interface, required=True)
    parser.add_argument("--sensor", required=True)
    args = parser.parse_args()
    if not any(
        args.address.network.subnet_of(ipaddress.IPv4Network(n))
        for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    ):
        parser.error("Use an approved private subnet")
    run(args.address, args.interface, args.sensor)

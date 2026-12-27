"""Owner-only workstation console. Run in the foreground."""

import argparse
import asyncio
import hashlib
import secrets
import shutil
import socket
import sqlite3
import tempfile
import time
import webbrowser
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path

import httpx2
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, Response
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from decoyloom.paths import workstation_home
from decoyloom.sessions import matches_exercise

HOME = workstation_home()
ASSETS = Path(__file__).with_name("console")
CONTROL = "http://127.0.0.1:8081"


def snapshot(source, destination):
    """Online backup, or restore into a fresh path only."""
    destination.touch(mode=0o600, exist_ok=False)
    try:
        with (
            closing(sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)) as db,
            closing(sqlite3.connect(destination)) as copy,
        ):
            db.backup(copy)
            copy.execute("PRAGMA journal_mode=DELETE")
            if copy.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                raise ValueError("Database integrity check failed")
            if copy.execute("PRAGMA foreign_key_check").fetchone():
                raise ValueError("Broken evidence reference")
            return {
                table: copy.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
                for table in ("events", "sessions", "alerts", "analyses")
            }
    except Exception:
        destination.unlink(missing_ok=True)
        raise


def backup(home):
    directory = home / "backups"
    directory.mkdir(mode=0o700, exist_ok=True)
    target = directory / datetime.now(UTC).strftime("events-%Y%m%dT%H%M%S%fZ.db")
    counts = snapshot(home / "data/control/events.db", target)
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        if snapshot(target, Path(tmp) / "restored.db") != counts:
            raise ValueError("Restore mismatch")
    print("Verified recovery", target, counts)


def local_accounts(database, events):
    """Owner-only join. Never add account information to control, exports or Jev."""
    if not database.is_file():
        return []
    matches = []
    try:
        with closing(
            sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True, timeout=0.1)
        ) as db:
            for event in events:
                if event.get("kind") != "network.request":
                    continue
                data = event["data"]
                headers = data.get("headers")
                trace = headers.get("x-request-id") if isinstance(headers, dict) else None
                if not isinstance(trace, str) or len(trace) != 32:
                    continue
                key = f"{trace}|{data.get('http_method')}|{data.get('path')}|{data.get('status')}"
                digest = hashlib.sha256(key.encode()).hexdigest()
                row = db.execute(
                    "SELECT uid,started,ended FROM receipts WHERE digest=?", (digest,)
                ).fetchone()
                if not row:
                    continue
                try:
                    observed = datetime.fromisoformat(event["observed_at"]).timestamp()
                except (KeyError, ValueError, TypeError, OverflowError):
                    continue
                uid, start, end = row
                if start <= observed <= end and 0 <= time.time() - end <= 3600:
                    matches.append({"event": event["id"], "uid": uid})
    except sqlite3.Error:
        return []
    if matches:
        # Avoid network-backed account lookups. A UID may have no local name.
        try:
            accounts = {}
            for line in Path("/etc/passwd").read_text().splitlines():
                parts = line.split(":")
                if len(parts) >= 3 and parts[2].isdigit():
                    accounts.setdefault(int(parts[2]), []).append(parts[0])
            for match in matches:
                names = accounts.get(match["uid"], [])
                if len(names) == 1:
                    match["account"] = names[0][:64]
        except (OSError, UnicodeError):
            pass
    return matches


def lab_evidence(database, events=()):
    """Attach private kernel observations only to matching, retained event IDs."""
    result = {"state": "off", "events": []}
    if not database.is_file():
        return result
    try:
        now = time.time()
        with closing(
            sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True, timeout=0.1)
        ) as db:
            status = db.execute("SELECT checked,state FROM status WHERE id=1").fetchone()
            if status and 0 <= now - status[0] < 12:
                result["state"] = status[1]
            for event in events:
                row = db.execute(
                    "SELECT observed,state,tag,local_bit FROM sightings WHERE uid=? "
                    "AND event_id=? AND session_id=? AND observed BETWEEN ? AND ?",
                    (
                        event.get("event_uid"),
                        event.get("id"),
                        event.get("session_id"),
                        now - 86400,
                        now,
                    ),
                ).fetchone()
                if not row:
                    continue
                observed, state, tag, bit = row
                detail = {"id": event["id"], "state": state}
                if tag and state == "reachable":
                    earlier = db.execute(
                        "SELECT session_id, max(observed) last_seen FROM sightings "
                        "WHERE tag=? AND observed>=? AND observed<? AND session_id!=? "
                        "GROUP BY session_id ORDER BY last_seen DESC LIMIT 5",
                        (tag, now - 86400, observed, event["session_id"]),
                    ).fetchall()
                    detail.update(
                        alias=tag[:12],
                        locally_administered=bool(bit),
                        earlier=[{"session": sid, "time": int(ts * 1000)} for sid, ts in earlier],
                    )
                result["events"].append(detail)
    except sqlite3.Error:
        return {"state": "unavailable", "events": []}
    return result


def profile_window(database, events):
    """Match retained UIDs against the full private tag, never an IP or display prefix."""
    now = time.time()
    try:
        with closing(
            sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True, timeout=0.1)
        ) as db:
            hits = []
            for e in events:
                row = db.execute(
                    "SELECT tag,observed FROM sightings WHERE uid=? AND event_id=? AND session_id=? "
                    "AND state='reachable' AND tag IS NOT NULL AND observed BETWEEN ? AND ?",
                    (e["event_uid"], e["id"], e["session_id"], now - 86400, now),
                ).fetchone()
                if row:
                    hits.append(row)
            if not hits or len({tag for tag, _ in hits}) != 1:
                return None
            tag, anchor = max(hits, key=lambda hit: hit[1])
            history = db.execute(
                "SELECT session_id,MAX(observed) FROM sightings WHERE tag=? AND state='reachable' "
                "AND observed BETWEEN ? AND ? GROUP BY session_id ORDER BY 2 DESC LIMIT 10",
                (tag, now - 86400, now),
            ).fetchall()
            matches = db.execute(
                "SELECT session_id,uid,event_id FROM sightings WHERE tag=? AND state='reachable' "
                "AND observed BETWEEN ? AND ? ORDER BY abs(observed-?) LIMIT 301",
                (tag, max(now - 86400, anchor - 900), min(now, anchor + 900), anchor),
            ).fetchall()
            return tag[:12], history, matches
    except sqlite3.Error:
        return None


async def incident_report(database, page, session, get):
    window = await asyncio.to_thread(profile_window, database, page["items"])
    if not window:
        return None
    alias, history, matches = window
    current = page["items"][0]["session_id"]
    sessions = list(dict.fromkeys([current] + [m[0] for m in matches]))
    partial = len(sessions) > 3 or len(matches) > 300
    matches = matches[:300]
    timeline, reviews = [], []
    exercise = False
    for sid in sessions[:3]:
        try:
            if sid == current:
                data, details = page, session
            else:
                data = await get("session_activity", session_id=sid, after_id=0, limit=100)
                details = (await get("get_session", session_id=sid))["session"]
        except (ValueError, httpx2.HTTPError):
            partial = True
            continue
        expected = {(uid, i) for s, uid, i in matches if s == sid}
        requests = [
            e
            for e in data["items"]
            if (e["event_uid"], e["id"]) in expected
            and e["session_id"] == sid
            and e["kind"] == "network.request"
        ]
        partial |= len(requests) != len(expected) or bool(data.get("has_more"))
        if not requests:
            continue
        exercise |= matches_exercise(requests)
        review = details.get("jev_review") or {}
        reviews.append(
            {
                "session": sid,
                **{
                    k: review.get(k)
                    for k in ("status", "model", "actor_hypothesis", "through_event")
                },
            }
        )
        ids = {e["request_id"] for e in requests if e.get("request_id")}
        for e in data["items"]:
            if e["session_id"] != sid or not (
                e in requests
                or (
                    e["kind"] in {"canary.followed", "canary.issued", "canary.reused"}
                    and e.get("request_id") in ids
                )
            ):
                continue
            d = e["data"]
            timeline.append(
                {
                    "id": e["id"],
                    "session": sid,
                    "time": e["observed_at"],
                    "kind": e["kind"],
                    "action": str(
                        d.get("tool_name")
                        or d.get("rpc_method")
                        or str(d.get("path", "")).split("?")[0]
                        or e["kind"]
                    )[:100],
                }
            )
    if not timeline:
        return None
    timeline.sort(key=lambda e: (datetime.fromisoformat(e["time"]), e["id"]))
    reuse = next((e for e in timeline if e["kind"] == "canary.reused"), None)
    summary = f"{len(reviews)} linked session(s), {len(timeline)} events. "
    summary += (
        "Synthetic credential reused." if reuse else "No credential reuse seen in this window."
    )
    issue = None
    if reuse:
        issue = {
            "request_data": {
                "name": "Honeypot synthetic credential reuse",
                "description": summary
                + " Identity unverified. Sessions "
                + ", ".join(r["session"] for r in reviews)
                + f". Evidence event {reuse['id']}.",
                "observation_time": int(datetime.fromisoformat(reuse["time"]).timestamp() * 1000),
                "issue_domain": "SECURITY",
                "category": "THREAT_INTELLIGENCE",
                "severity": "HIGH",
                "tags": "decoyloom,canary-reuse",
                "type": "Honeypot Detection",
                "is_excluded": False,
                "is_starred": False,
                "custom_fields": {},
            }
        }
    return {
        "alias": alias,
        "history": history,
        "timeline": timeline,
        "reviews": reviews,
        "summary": summary,
        "exercise": exercise,
        "partial": partial,
        "issue": issue,
    }


def _stream_status(home, latest, named=False):
    """Inspect only local delivery metadata without loading forwarded evidence."""
    result = {}
    for stream in ("events", "alerts"):
        path = home / f"http-{stream}.db"
        if not path.is_file():
            continue
        try:
            with closing(
                sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=0.1)
            ) as db:
                transport = "https"
                if named:
                    target = db.execute("SELECT transport FROM receiver WHERE id=1").fetchone()
                    if not target:
                        continue
                    transport = target[0]
                cursor = db.execute("SELECT value FROM cursor WHERE id=1").fetchone()[0]
                if db.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='continuity'"
                ).fetchone():
                    stopped = db.execute(
                        "SELECT problem,high,deleted,detected_at FROM continuity WHERE id=1 AND problem IS NOT NULL"
                    ).fetchone()
                    if stopped:
                        result[stream] = {
                            "transport": transport,
                            "state": stopped[0],
                            "cursor": cursor,
                            "last_assigned": stopped[1],
                            "last_deleted": stopped[2],
                            "detected_at": stopped[3],
                        }
                        continue
                blocked = db.execute(
                    "SELECT status FROM deliveries WHERE alert_id>? ORDER BY alert_id LIMIT 1",
                    (cursor,),
                ).fetchone()
                row = db.execute(
                    "SELECT poll,ack,latency_ms FROM http_status WHERE id=1"
                ).fetchone()
                if not row:
                    continue
                poll, ack, elapsed = row
                age = int(time.time()) - poll
                state = "polling" if 0 <= age < 30 else "stale"
                if blocked and (
                    blocked[0] == "needs_review" or (blocked[0] == "sending" and age >= 30)
                ):
                    state = "review required"
                if blocked and blocked[0] == "connect_failed":
                    state = "connection failed"
                elif blocked and blocked[0] == "retry_ready":
                    state = "retry authorized"
                detail = {
                    "transport": transport,
                    "state": state,
                    "cursor": cursor,
                    "last_ack": ack,
                    "http_ms": elapsed,
                }
                if stream == "events" and latest is not None:
                    detail["id_gap"] = max(0, latest - cursor)
                result[stream] = detail
        except sqlite3.Error:
            result[stream] = {"state": "status unavailable"}
    return result


def forwarding_status(home, latest):
    result = _stream_status(home, latest)
    root = home / "receivers"
    if root.is_dir():
        for directory in sorted(root.iterdir())[:32]:
            if directory.is_symlink() or not directory.is_dir():
                continue
            for key, detail in _stream_status(directory, latest, named=True).items():
                result[f"{directory.name} · {key}"] = detail
    return result


def application(authority, ticket, token_file):
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)
    origin = "http://" + authority

    @app.middleware("http")
    async def guard(request: Request, call_next):
        h = request.headers
        if h.get("host") != authority or h.get("origin", origin) != origin:
            return Response(status_code=403)
        if request.url.path.startswith("/api/") and not secrets.compare_digest(
            h.get("authorization", "").encode(), ("Bearer " + ticket).encode()
        ):
            return Response(status_code=401)
        response = await call_next(request)
        response.headers.update(
            {
                "Cache-Control": "no-store",
                "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
                "Referrer-Policy": "no-referrer",
                "X-Content-Type-Options": "nosniff",
            }
        )
        return response

    @app.get("/api/live")
    async def live(minutes: int = 60):
        if minutes not in (15, 60, 1440):
            return Response(status_code=400)
        return await fetch(minutes=minutes)

    @app.get("/api/session/{sid}")
    async def session(sid: str, after: int = 0):
        if (
            len(sid) != 16
            or any(c not in "0123456789abcdef" for c in sid)
            or not 0 <= after < 2**63
        ):
            return Response(status_code=400)
        return await fetch(sid=sid, after=after)

    @app.get("/api/history")
    async def history(after: int = 0):
        if not 0 <= after < 2**63:
            return Response(status_code=400)
        return await fetch(after=after, history=True)

    async def fetch(minutes=60, sid=None, after=0, history=False):
        try:
            headers = {"Authorization": "Bearer " + token_file.read_text().strip()}
            async with (
                asyncio.timeout(10),
                httpx2.AsyncClient(
                    headers=headers, trust_env=False, follow_redirects=False
                ) as http,
                streamable_http_client(CONTROL + "/mcp", http_client=http) as (read, write),
                ClientSession(read, write) as api,
            ):
                await api.initialize()

                async def get(tool, **params):
                    result = await api.call_tool(tool, params)
                    if result.is_error or not isinstance(result.structured_content, dict):
                        raise ValueError("Invalid management response")
                    return result.structured_content

                if history:
                    return await get("list_events", after_id=after, limit=100)
                if sid:
                    session = await get("get_session", session_id=sid)
                    page = await get("session_activity", session_id=sid, after_id=after, limit=100)
                    accounts = await asyncio.to_thread(
                        local_accounts, HOME / "local-receipts.db", page["items"]
                    )
                    lab = await asyncio.to_thread(lab_evidence, HOME / "extreme.db", page["items"])
                    report = None
                    if lab["events"]:
                        try:
                            async with asyncio.timeout(3):
                                report = await incident_report(
                                    HOME / "extreme.db", page, session["session"], get
                                )
                        except TimeoutError:
                            pass
                    return {
                        "incident": report,
                        "session": session["session"],
                        "page": page,
                        "local_accounts": accounts,
                        "lab": lab,
                    }
                summary = await get("get_intelligence", minutes=minutes)
                cursor = max(0, (summary["last_event_id"] or 0) - 200)
                page = await get("list_events", after_id=cursor, limit=200)
                return {
                    "summary": summary,
                    "forwarding": await asyncio.to_thread(
                        forwarding_status, HOME, summary["last_event_id"]
                    ),
                    "lab": await asyncio.to_thread(lab_evidence, HOME / "extreme.db"),
                    "items": [e for e in page["items"] if e["observed_at"] >= summary["since"]],
                }
        except (OSError, httpx2.HTTPError, ValueError, ExceptionGroup):
            return Response(status_code=503)

    @app.get("/")
    async def index():
        return FileResponse(ASSETS / "index.html")

    @app.get("/{asset}")
    async def static(asset: str):
        if asset not in ("app.js", "style.css"):
            return Response(status_code=404)
        return FileResponse(ASSETS / asset)

    return app


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["dashboard", "backup", "resources"])
    action = parser.parse_args().action
    if action == "backup":
        backup(HOME)
    elif action == "resources":
        print("Storage free (MiB)", shutil.disk_usage(HOME).free // 2**20)
        print(
            "Control database and journal (bytes)",
            sum(p.stat().st_size for p in (HOME / "data/control").glob("events.db*")),
        )
    else:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            authority = "127.0.0.1:" + str(sock.getsockname()[1])
            ticket = secrets.token_urlsafe(32)
            app = application(authority, ticket, HOME / "secrets/read_token")
            config = uvicorn.Config(
                app, access_log=False, proxy_headers=False, limit_concurrency=16
            )

            class BrowserServer(uvicorn.Server):
                async def startup(self, sockets=None):
                    await super().startup(sockets)
                    asyncio.get_running_loop().run_in_executor(
                        None, webbrowser.open, "http://" + authority + "/#" + ticket
                    )

            BrowserServer(config).run(sockets=[sock])

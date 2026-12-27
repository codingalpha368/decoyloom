"""Opt-in Linux lab entrance. Forwards only to the loopback decoy."""

import asyncio
import hashlib
import os
import secrets
import socket
import sqlite3
import time
from contextlib import asynccontextmanager, closing
from pathlib import Path

import httpx
import uvicorn
from fastapi import FastAPI, Request, Response

from decoyloom.paths import workstation_home

AUTHORITY = "127.0.0.1:18080"
TARGET = httpx.URL("http://127.0.0.1:8080")
HOME = workstation_home()
HEADERS = {
    "accept",
    "accept-language",
    "user-agent",
    "content-type",
    "if-match",
    "if-none-match",
    "mcp-method",
    "mcp-name",
    "mcp-protocol-version",
    "mcp-session-id",
    "last-event-id",
}
RETURN = {
    "content-type",
    "allow",
    "etag",
    "content-disposition",
    "cache-control",
    "x-content-type-options",
    "mcp-session-id",
    "mcp-protocol-version",
}


def socket_uid(port, table=Path("/proc/net/tcp")):
    """Only the client half of one established IPv4 loopback connection."""
    source = f"0100007F:{port:04X}"
    target = f"0100007F:{18080:04X}"
    matches = []
    try:
        with table.open() as stream:
            for index, line in enumerate(stream):
                if index > 16384:
                    return None
                fields = line.split()
                if fields[1:4] == [source, target, "01"] and int(fields[9]) > 0:
                    matches.append(int(fields[7]))
    except (OSError, ValueError, IndexError):
        return None
    return matches[0] if len(matches) == 1 else None


def application(database, transport=None):
    @asynccontextmanager
    async def lifespan(app):
        with closing(sqlite3.connect(database)) as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS receipts(digest TEXT PRIMARY KEY, uid INTEGER, started REAL, ended REAL)"
            )

            def prune():
                with db:
                    db.execute("DELETE FROM receipts WHERE ended < ?", (time.time() - 3600,))
                    db.execute(
                        "DELETE FROM receipts WHERE rowid IN (SELECT rowid FROM receipts ORDER BY rowid DESC LIMIT -1 OFFSET 2048)"
                    )

            with db:
                db.execute("DELETE FROM receipts")

            async def expire():
                while True:
                    await asyncio.sleep(60)
                    prune()

            async def no_cookies(request):
                request.headers.pop("cookie", None)

            async with httpx.AsyncClient(
                event_hooks={"request": [no_cookies]},
                transport=transport,
                trust_env=False,
                follow_redirects=False,
                timeout=8,
                limits=httpx.Limits(max_connections=12, max_keepalive_connections=0),
            ) as client:
                app.state.client = client
                app.state.db = db
                app.state.prune = prune
                task = asyncio.create_task(expire())
                try:
                    yield
                finally:
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)
                    with db:
                        db.execute("DELETE FROM receipts")

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

    @app.api_route("/{path:path}", methods=["GET", "POST", "DELETE", "HEAD"])
    async def forward(request: Request):
        if (
            not request.client
            or request.client.host != "127.0.0.1"
            or request.headers.getlist("host") != [AUTHORITY]
            or request.headers.getlist("origin") not in ([], ["http://" + AUTHORITY])
            or request.headers.get("sec-fetch-site", "none") not in ("none", "same-origin")
        ):
            return Response(status_code=403)
        raw = request.scope["raw_path"]
        query = request.scope["query_string"]
        if not raw.startswith(b"/") or raw.startswith(b"//") or len(raw) > 256 or len(query) > 1024:
            return Response(status_code=400)
        try:
            url = TARGET.copy_with(raw_path=raw + (b"?" + query if query else b""))
            if url.host != TARGET.host or url.port != 8080 or url.scheme != "http":
                return Response(status_code=400)
            async with asyncio.timeout(12):
                content = bytearray()
                async for chunk in request.stream():
                    if len(content) + len(chunk) > 65536:
                        return Response(status_code=413)
                    content.extend(chunk)
                uid = await asyncio.to_thread(socket_uid, request.client.port)
                trace = secrets.token_hex(16)
                headers = {k: v for k, v in request.headers.items() if k in HEADERS and v.isascii()}
                headers["x-request-id"] = trace
                headers["accept-encoding"] = "identity"
                start = time.time()
                async with app.state.client.stream(
                    request.method, url, headers=headers, content=bytes(content)
                ) as result:
                    body = bytearray()
                    async for chunk in result.aiter_raw():
                        if len(body) + len(chunk) > 1048576:
                            return Response(status_code=502)
                        body.extend(chunk)
                    if uid is not None:
                        key = (
                            f"{trace}|{request.method}|{request.scope['path']}|{result.status_code}"
                        )
                        digest = hashlib.sha256(key.encode()).hexdigest()
                        with app.state.db:
                            app.state.db.execute(
                                "INSERT INTO receipts VALUES(?,?,?,?)",
                                (digest, uid, start, time.time()),
                            )
                            app.state.prune()
                    return Response(
                        bytes(body),
                        status_code=result.status_code,
                        headers={k: v for k, v in result.headers.items() if k in RETURN},
                    )
        except (ValueError, httpx.InvalidURL):
            return Response(status_code=400)
        except (TimeoutError, httpx.HTTPError):
            return Response(status_code=502)

    return app


if __name__ == "__main__":
    os.umask(0o077)
    HOME.mkdir(mode=0o700, parents=True, exist_ok=True)
    if HOME.stat().st_mode & 0o077 or HOME.stat().st_uid != os.getuid():
        raise SystemExit("Private owner directory required")
    with socket.socket() as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 18080))
        sock.listen(16)
        config = uvicorn.Config(
            application(HOME / "local-receipts.db"),
            proxy_headers=False,
            access_log=False,
            limit_concurrency=16,
            timeout_keep_alive=3,
            ws="none",
        )
        uvicorn.Server(config).run(sockets=[sock])

"""Owner-configured CEF transports. Destinations never depend on visitor input."""

import asyncio
import hashlib
import os
import re
import ssl
import stat
import tomllib
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from urllib.parse import urlsplit

import httpx

NAME = re.compile(r"[a-z][a-z0-9_-]{0,31}")


def private_file(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("Expected an owner-only regular file")
    return path


def settings(home, name):
    if not NAME.fullmatch(name):
        raise ValueError("Invalid receiver name")
    directory = home / "secrets" / "collectors" / name
    config = tomllib.loads(private_file(directory / "receiver.toml").read_text())
    if set(config) - {"url", "bearer", "private_ca", "mutual_tls"}:
        raise ValueError("Unknown receiver option")
    if any(type(v) is not bool for k, v in config.items() if k != "url"):
        raise ValueError("Expected boolean receiver options")
    url = config.get("url")
    if (
        not isinstance(url, str)
        or not re.fullmatch(r"[!-~]{1,2048}", url)
        or any(c in url for c in "?#@\\")
    ):
        raise ValueError("Expected a fixed receiver URL without credentials or query")
    target = urlsplit(url)
    if target.scheme not in ("https", "syslog+tls") or not target.hostname or target.port == 0:
        raise ValueError("Only HTTPS and TLS syslog are supported")
    if target.scheme == "syslog+tls" and (target.path or config.get("bearer")):
        raise ValueError("Syslog accepts only a host and optional port")
    context = ssl.create_default_context(
        cafile=str(directory / "ca.pem") if config.get("private_ca") else None
    )
    if config.get("mutual_tls"):
        context.load_cert_chain(
            directory / "client.pem", private_file(directory / "client.key"), password=""
        )
    headers = {}
    if config.get("bearer"):
        token = private_file(directory / "bearer").read_text().strip()
        if not re.fullmatch(r"[!-~]{1,4096}", token):
            raise ValueError("Invalid receiver token")
        headers["Authorization"] = "Bearer " + token
    return url, context, headers


def bind_receiver(ledger, url):
    """Refuse to silently carry a cursor across a destination change."""
    identity = hashlib.sha256(url.encode()).hexdigest()
    with ledger.db:
        ledger.db.execute(
            "CREATE TABLE IF NOT EXISTS receiver(id INTEGER PRIMARY KEY, digest TEXT, transport TEXT)"
        )
        ledger.db.execute(
            "INSERT OR IGNORE INTO receiver VALUES(1,?,?)", (identity, urlsplit(url).scheme)
        )
        if ledger.db.execute("SELECT digest FROM receiver WHERE id=1").fetchone()[0] != identity:
            raise ValueError("Receiver changed. Choose a new receiver name.")


def syslog_frame(line):
    """RFC 5424 message with RFC 5425 octet counting and local0 facility."""
    severity = int(line.split("|", 7)[6])
    priority = 128 + (2 if severity >= 10 else 3 if severity >= 7 else 4 if severity >= 4 else 6)
    stamp = datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    message = f"<{priority}>1 {stamp} - north-quay - CEF - {line}".encode()
    return str(len(message)).encode("ascii") + b" " + message


class BeforeWrite(ConnectionError):
    """The syslog connection failed before a frame could be written."""


class Syslog:
    def __init__(self, target, context):
        self.target = target
        self.context = context
        self.writer = None

    async def send(self, line):
        if self.writer is None or self.writer.is_closing() or self.reader.at_eof():
            if self.writer:
                self.writer.close()
            try:
                async with asyncio.timeout(10):
                    self.reader, self.writer = await asyncio.open_connection(
                        self.target.hostname,
                        self.target.port or 6514,
                        ssl=self.context,
                        server_hostname=self.target.hostname,
                    )
            except ssl.SSLCertVerificationError:
                raise
            except OSError as exc:
                raise BeforeWrite("TLS connection failed before write") from exc
        async with asyncio.timeout(10):
            self.writer.write(syslog_frame(line))
            await self.writer.drain()

    async def close(self):
        if self.writer:
            self.writer.close()
            async with asyncio.timeout(5):
                await self.writer.wait_closed()


class HTTPS:
    def __init__(self, client, url):
        self.client, self.url = client, url

    async def send(self, line):
        async with asyncio.timeout(10):
            async with self.client.stream(
                "POST",
                self.url,
                content=line.encode("utf-8"),
                headers={"Content-Type": "text/plain; charset=utf-8"},
            ) as response:
                response.raise_for_status()


class Xsiam:
    def __init__(self, client):
        self.client = client

    async def send(self, line):
        result = await self.client.post(
            "/logs/v1/event", json={"logs": [{"source": "agent-honeypot", "log": line}]}
        )
        result.raise_for_status()
        if str(result.json().get("error")).lower() != "false":
            raise RuntimeError("Collector did not acknowledge the event")


@asynccontextmanager
async def receiver(url, context, headers):
    target = urlsplit(url)
    if target.scheme == "syslog+tls":
        stream = Syslog(target, context)
        try:
            yield stream
        finally:
            await stream.close()
    elif target.scheme == "https":
        async with httpx.AsyncClient(
            verify=context, headers=headers, follow_redirects=False, trust_env=False, timeout=10
        ) as client:
            yield HTTPS(client, url)
    else:
        raise ValueError("Invalid receiver scheme")

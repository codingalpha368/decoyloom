"""Portable CEF wire tests use only ephemeral loopback listeners and test certificates."""

import asyncio
import ssl
import subprocess
from contextlib import closing
from pathlib import Path

import httpx
import pytest
from test_local_console import script

from agent_honeypot import collectors
from agent_honeypot.xsiam import DeliveryLedger

LINE = "CEF:0|North Quay|Agent Honeypot|2.3.1|canary_reused|Credential reused|8|msg=Helsinki €"


def profile(tmp_path, name, url, extra=""):
    directory = tmp_path / "secrets" / "collectors" / name
    directory.mkdir(parents=True, exist_ok=True)
    file = directory / "receiver.toml"
    file.write_text(f'url = "{url}"\n' + extra)
    file.chmod(0o600)
    return directory


@pytest.fixture
def tls(tmp_path):
    cert = tmp_path / "test.pem"
    key = tmp_path / "test.key"
    subprocess.run(
        [
            "openssl",
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-x509",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
            "-keyout",
            str(key),
            "-out",
            str(cert),
        ],
        capture_output=True,
        check=True,
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    context.load_verify_locations(cert)
    context.verify_mode = ssl.CERT_REQUIRED
    return context, cert, key


@pytest.mark.parametrize("transport", ["https", "syslog+tls"])
async def test_loopback_mutual_tls(tls, tmp_path, transport):
    context, cert, key = tls
    done = asyncio.get_running_loop().create_future()

    async def accept(reader, writer):
        try:
            assert writer.get_extra_info("peercert")
            if transport == "https":
                headers = await reader.readuntil(b"\r\n\r\n")
                assert headers.startswith(b"POST /ingest HTTP/1.1")
                assert b"Authorization: Bearer synthetic-only" in headers
                assert b"Content-Type: text/plain; charset=utf-8" in headers
                length = int(headers.split(b"Content-Length: ")[1].split(b"\r")[0])
                assert (await reader.readexactly(length)).decode() == LINE
                writer.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                await writer.drain()
            else:
                for _ in range(2):
                    length = int(await reader.readuntil(b" "))
                    message = await reader.readexactly(length)
                    assert message.startswith(b"<131>1 ")
                    assert message.decode().endswith(" - north-quay - CEF - " + LINE)
            done.set_result(True)
        except (
            AssertionError,
            OSError,
            ValueError,
            IndexError,
            asyncio.IncompleteReadError,
        ) as exc:
            done.set_exception(exc)
        finally:
            writer.close()

    async with await asyncio.start_server(accept, "127.0.0.1", 0, ssl=context) as server:
        port = server.sockets[0].getsockname()[1]
        web = transport == "https"
        url = f"{transport}://127.0.0.1:{port}" + ("/ingest" if web else "")
        folder = profile(
            tmp_path,
            "archive",
            url,
            "private_ca=true\nmutual_tls=true\n" + ("bearer=true\n" if web else ""),
        )
        (folder / "ca.pem").write_bytes(cert.read_bytes())
        (folder / "client.pem").write_bytes(cert.read_bytes())
        (folder / "client.key").write_bytes(key.read_bytes())
        (folder / "client.key").chmod(0o600)
        (folder / "bearer").write_text("synthetic-only")
        (folder / "bearer").chmod(0o600)
        async with (
            asyncio.timeout(5),
            collectors.receiver(*collectors.settings(tmp_path, "archive")) as sink,
        ):
            await sink.send(LINE)
            if not web:
                await sink.send(LINE)
            assert await done


@pytest.mark.parametrize(
    "url",
    [
        "http://example.test",
        "syslog://example.test",
        "https://name@host/",
        "https://host/?secret=1",
        "syslog+tls://host/unexpected",
        "https://host:0",
        "https://host/#frag",
    ],
)
def test_invalid_destination(tmp_path, url):
    profile(tmp_path, "a", url)
    with pytest.raises(ValueError):
        collectors.settings(tmp_path, "a")


def test_secrets_and_scope(tmp_path):
    root = profile(tmp_path, "a", "https://example.test", "bearer=true")
    (root / "bearer").write_text("synthetic")
    (root / "bearer").chmod(0o644)
    for name in ("a", "../a", ""):
        with pytest.raises(ValueError):
            collectors.settings(tmp_path, name)


async def test_receiver_isolation_and_redirect(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    forward = script("forward_http")
    console = script("console")
    calls = []

    def redirect(request):
        calls.append(request.url.host)
        return httpx.Response(307, headers={"Location": "https://other.invalid"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(redirect)) as client:
        for name in ("bad", "good"):
            url = f"https://{name}.invalid/"
            path = tmp_path / "receivers" / name / "http-events.db"
            with closing(DeliveryLedger(path)) as ledger:
                collectors.bind_receiver(ledger, url)
                forward.heartbeat(ledger)
                if name == "bad":
                    with pytest.raises(httpx.HTTPStatusError):
                        await forward.deliver(collectors.HTTPS(client, url), ledger, 1, "evt", LINE)
                    with pytest.raises(RuntimeError):
                        await forward.deliver(collectors.HTTPS(client, url), ledger, 1, "evt", LINE)
                    assert ledger.cursor() == 0
                else:
                    ledger.advance(1)
                with pytest.raises(ValueError):
                    collectors.bind_receiver(ledger, url + "different")
    assert calls == ["bad.invalid"]
    status = console.forwarding_status(tmp_path, 1)
    assert status["bad · events"]["state"] == "review required"
    assert status["good · events"]["id_gap"] == 0


def test_heartbeat_prunes_only_old_successes(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    forward = script("forward_http")
    with closing(DeliveryLedger(tmp_path / "events.db")) as ledger:
        for i, status in ((1, "accepted"), (2, "needs_review"), (10001, "accepted")):
            ledger.prepare(i, {})
            ledger.finish(i, status)
        ledger.advance(10001)
        forward.heartbeat(ledger)
        assert ledger.db.execute(
            "SELECT alert_id FROM deliveries ORDER BY alert_id"
        ).fetchall() == [(2,), (10001,)]
        assert ledger.cursor() == 10001


async def test_unknown_ca_does_not_send(tmp_path, tls):
    context, _, _ = tls
    connected = []

    async def accept(reader, writer):
        connected.append(True)
        writer.close()

    async with await asyncio.start_server(accept, "127.0.0.1", 0, ssl=context) as server:
        port = server.sockets[0].getsockname()[1]
        profile(tmp_path, "reject", f"syslog+tls://127.0.0.1:{port}")
        async with collectors.receiver(*collectors.settings(tmp_path, "reject")) as sink:
            with pytest.raises(ssl.SSLCertVerificationError):
                await sink.send(LINE)
    assert not connected


def test_partial_receiver_initialization_isolated(tmp_path):
    console = script("console")
    path = tmp_path / "receivers" / "stopped" / "http-events.db"
    with closing(DeliveryLedger(path)) as ledger:
        ledger.db.execute("CREATE TABLE receiver(id INTEGER PRIMARY KEY,transport TEXT)")
    assert console.forwarding_status(tmp_path, 1) == {}


@pytest.mark.parametrize("name", ["", "../unsafe", "missing"])
async def test_bad_name_never_falls_back_to_xsiam(tmp_path, monkeypatch, name):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    forward = script("forward_http")
    monkeypatch.setattr(forward, "HOME", tmp_path)
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    (secrets / "collector_url").write_text(
        "https://api-lab.xdr.eu.paloaltonetworks.com/logs/v1/event"
    )
    (secrets / "collector_token").write_text("unrelated")
    (secrets / "collector_token").chmod(0o600)
    with pytest.raises((ValueError, FileNotFoundError)):
        async with forward.open_collector(name, secrets):
            pytest.fail("Unexpected fallback")


async def test_default_xsiam_still_uses_scoped_auth(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    forward = script("forward_http")
    (tmp_path / "collector_url").write_text(
        "https://api-lab.xdr.eu.paloaltonetworks.com/logs/v1/event"
    )
    (tmp_path / "collector_token").write_text("synthetic-only")
    (tmp_path / "collector_token").chmod(0o600)
    async with forward.open_collector(None, tmp_path) as (sink, url):
        assert isinstance(sink, collectors.Xsiam)
        assert sink.client.headers["authorization"] == "Basic synthetic-only"
        assert not sink.client.follow_redirects
        assert url.endswith("/logs/v1/event")


async def test_worker_recovers_after_real_loopback_outage(tls, tmp_path, monkeypatch):
    """Run the actual worker against a closed port, then bring up a TLS receiver."""
    import socket
    import sys

    from test_forward_http import control_response

    monkeypatch.syspath_prepend(str(Path(__file__).parents[1] / "scripts"))
    forward = script("forward_http")
    console = script("console")
    monkeypatch.setattr(forward, "HOME", tmp_path)
    monkeypatch.setattr(
        sys, "argv", ["forward_http", "--receiver", "local", "--send", "--follow", "--after", "0"]
    )
    client = httpx.AsyncClient
    monkeypatch.setattr(
        forward.httpx,
        "AsyncClient",
        lambda **kwargs: client(transport=httpx.MockTransport(control_response), **kwargs),
    )
    context, cert, key = tls
    received = []
    ready = asyncio.Event()

    async def accept(reader, writer):
        try:
            count = int(await reader.readuntil(b" "))
            received.append(await reader.readexactly(count))
            ready.set()
        finally:
            writer.close()

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        folder = profile(
            tmp_path,
            "local",
            f"syslog+tls://127.0.0.1:{port}",
            "private_ca=true\nmutual_tls=true\n",
        )
        (tmp_path / "secrets/read_token").write_text("only-for-mock-control")
        (folder / "ca.pem").write_bytes(cert.read_bytes())
        (folder / "client.pem").write_bytes(cert.read_bytes())
        (folder / "client.key").write_bytes(key.read_bytes())
        (folder / "client.key").chmod(0o600)
        worker = asyncio.create_task(forward.main())
        try:
            async with asyncio.timeout(10):
                while (
                    console.forwarding_status(tmp_path, 0).get("local · alerts", {}).get("state")
                    != "connection failed"
                ):
                    if worker.done():
                        await worker
                    await asyncio.sleep(0.02)
                sock.listen()
                async with await asyncio.start_server(accept, sock=sock, ssl=context):
                    await ready.wait()
                    assert b"|canary_reused|" in received[0]
                    assert len(received) == 1
                    status = console.forwarding_status(tmp_path, 0)["local · alerts"]
                    assert status["cursor"] == 4 and status["state"] == "polling"
        finally:
            worker.cancel()
            with pytest.raises(asyncio.CancelledError):
                await worker

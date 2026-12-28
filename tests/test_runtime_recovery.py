import asyncio
import json
from unittest.mock import AsyncMock

import pytest

from decoyloom import recovery


def test_delay_is_bounded():
    assert [recovery.delay(n) for n in (1, 2, 3, 10, 100000)] == [2, 4, 8, 300, 300]


async def test_worker_recovers_and_honors_shutdown(monkeypatch, capsys):
    monkeypatch.setattr(recovery, "delay", lambda n: 0)
    worker = AsyncMock(
        side_effect=[RuntimeError("visitor credentials"), None, asyncio.CancelledError()]
    )
    with pytest.raises(asyncio.CancelledError):
        retries = []
        await recovery.keep_running("delivery", worker, retries=retries)
    assert len(retries) == 2
    assert "visitor" not in str(retries)
    assert retries[0]["event"] == "worker_retry"
    assert worker.await_count == 3
    logs = capsys.readouterr().err
    assert "visitor" not in logs and "RuntimeError" in logs and "unexpected_return" in logs


@pytest.mark.parametrize("code", [200, 307, 500])
async def test_local_probe(code, monkeypatch):
    async def serve(reader, writer):
        request = await reader.readuntil(b"\r\n\r\n")
        assert request.startswith(b"GET /healthz HTTP/1.1")
        writer.write(f"HTTP/1.1 {code} Test\r\nLocation: https://example.invalid\r\n\r\n".encode())
        await writer.drain()
        writer.close()

    monkeypatch.setenv("HTTP_PROXY", "http://example.invalid")
    async with await asyncio.start_server(serve, "127.0.0.1", 0) as server:
        assert await recovery.probe(server.sockets[0].getsockname()[1]) is (code == 200)


async def test_only_consecutive_failures_restart(monkeypatch, capsys):
    stopping = asyncio.Event()
    spawned = []
    probes = iter([False, False, True, False, False, False, True])

    class Child:
        returncode = None

        def __init__(self):
            self.done = asyncio.Event()

        async def wait(self):
            await self.done.wait()
            return self.returncode

        def terminate(self):
            self.returncode = -15
            self.done.set()

    async def launch(*args):
        assert "--supervise" not in args
        if spawned:
            assert spawned[-1].returncode is not None
        spawned.append(Child())
        return spawned[-1]

    async def probe(port):
        assert port == 8081
        if len(spawned) == 2:
            stopping.set()
        return next(probes)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", launch)
    monkeypatch.setattr(recovery, "probe", probe)
    monkeypatch.setattr(recovery, "INTERVAL", 0.001)
    monkeypatch.setattr(recovery, "delay", lambda n: 0.001)
    await asyncio.wait_for(recovery.supervise("control", "127.0.0.1", stopping), 1)
    assert len(spawned) == 2
    assert list(probes) == []
    events = [
        json.loads(line.removeprefix("recovery "))["event"]
        for line in capsys.readouterr().err.splitlines()
    ]
    assert events == ["healthy", "failed_health_checks", "healthy"]

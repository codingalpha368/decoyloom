"""Supervise one fixed local service and its independent background tasks."""

import asyncio
import contextlib
import json
import signal
import sys
import time
from datetime import UTC, datetime

PORTS = {"ingress": 8080, "sensor": 8080, "control": 8081}
INTERVAL = 5
STABLE = 300


def delay(attempt):
    return min(300, 2 ** min(attempt, 9))


def record(role, event, **fields):
    # No exception messages, request values, subprocess output or environment.
    print(
        "recovery "
        + json.dumps(
            dict(
                at=datetime.now(UTC).isoformat(timespec="seconds"), role=role, event=event, **fields
            )
        ),
        file=sys.stderr,
        flush=True,
    )


async def keep_running(role, worker, *, retries=None):
    """Retry long-lived tasks independently. Cancellation always propagates."""
    attempts = 0
    while True:
        started = time.monotonic()
        try:
            await worker()
            reason = "unexpected_return"
        except Exception as exc:  # noqa: BLE001 - worker boundary, cancellation propagates
            reason = type(exc).__name__
        if time.monotonic() - started >= STABLE:
            attempts = 0
        attempts += 1
        if retries is not None:
            retries.append(
                {
                    "role": role,
                    "event": "worker_retry",
                    "at": datetime.now(UTC).isoformat(timespec="seconds"),
                    "wait_seconds": delay(attempts),
                }
            )
        record(role, "worker_retry", reason=reason, wait=delay(attempts))
        await asyncio.sleep(delay(attempts))


async def probe(port):
    """Only our local listener. Never follow redirects, use proxies or read bodies."""
    try:
        async with asyncio.timeout(2):
            reader, writer = await asyncio.open_connection("127.0.0.1", port, limit=1024)
            try:
                writer.write(
                    f"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n".encode()
                )
                await writer.drain()
                line = await reader.readline()
                return line.startswith(b"HTTP/1.1 200 ")
            finally:
                writer.close()
    except (OSError, ValueError):
        return False


async def stop_child(child):
    if child.returncode is not None:
        return
    with contextlib.suppress(ProcessLookupError):
        child.terminate()
    try:
        await asyncio.wait_for(child.wait(), timeout=6)
    except TimeoutError:
        with contextlib.suppress(ProcessLookupError):
            child.kill()
        await child.wait()


async def supervise(role, host, stop):
    """Own a single child. Wait for exit before starting a replacement."""
    attempts = 0
    while not stop.is_set():
        child = await asyncio.create_subprocess_exec(
            sys.executable, "-m", "decoyloom.cli", role, "--host", host
        )
        failed = 0
        ready = None
        reason = "process_exit"
        exited = asyncio.create_task(child.wait())
        stopping = asyncio.create_task(stop.wait())
        try:
            pause = min(5, INTERVAL)
            while not (
                await asyncio.wait(
                    (exited, stopping), timeout=pause, return_when=asyncio.FIRST_COMPLETED
                )
            )[0]:
                pause = INTERVAL
                if await probe(PORTS[role]):
                    if ready is None:
                        if attempts or failed:
                            record(role, "healthy")
                        ready = time.monotonic()
                    failed = 0
                    if time.monotonic() - ready >= STABLE:
                        attempts = 0
                else:
                    failed += 1
                    pause = min(INTERVAL, 2)
                    ready = None
                    if failed >= 3:
                        reason = "failed_health_checks"
                        break
        finally:
            stopping.cancel()
            await stop_child(child)
            await asyncio.gather(exited, stopping, return_exceptions=True)
        if stop.is_set():
            return
        attempts += 1
        record(role, reason, exit_code=child.returncode, wait=delay(attempts))
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), timeout=delay(attempts))


async def run(role, host):
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    await supervise(role, host, stop)

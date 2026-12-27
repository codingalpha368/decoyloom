"""Forward high-confidence honeypot rule alerts to XSIAM from a trusted collector."""

import argparse
import asyncio
import fcntl
import ipaddress
import json
import os
import shlex
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from .security import redact


def read_env(path):
    values = {}
    for line in path.read_text().splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, raw = line.split("=", 1)
            parts = shlex.split(raw, comments=True, posix=True)
            values[key.strip().removeprefix("export ")] = parts[0] if parts else ""
    return values


def cortex_client(path):
    values = read_env(path)
    url = values["CORTEX_MCP_PAPI_URL"].rstrip("/")
    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or parsed.username
        or parsed.password
        or not (parsed.hostname or "").endswith(".paloaltonetworks.com")
    ):
        raise ValueError("An official HTTPS Cortex tenant API URL is required")
    return httpx.AsyncClient(
        base_url=url + "/",
        trust_env=False,
        timeout=30,
        follow_redirects=False,
        headers={
            "Authorization": values["CORTEX_MCP_PAPI_AUTH_HEADER"],
            "x-xdr-auth-id": values["CORTEX_MCP_PAPI_AUTH_ID"],
        },
    )


async def api_post(client, path, request_data):
    suffix = "" if path == "issue" else "/"
    response = await client.post(
        "public_api/v1/" + path.strip("/") + suffix, json={"request_data": request_data}
    )
    response.raise_for_status()
    result = response.json()
    reply = result.get("reply")
    if reply is False or (isinstance(reply, dict) and reply.get("err_code")):
        raise RuntimeError("The Cortex API returned an application error")
    if path == "issue" and not (
        isinstance(reply, dict)
        and isinstance(reply.get("external_id"), (str, int))
        and reply["external_id"]
    ):
        raise RuntimeError("The Cortex API did not confirm the created issue identifier")
    return result


async def endpoint_candidates(cortex, source_ip):
    result = await api_post(
        cortex,
        "endpoints/get_endpoint",
        {
            "filters": [{"field": "ip_list", "operator": "in", "value": [source_ip]}],
            "search_from": 0,
            "search_to": 100,
        },
    )
    fields = (
        "endpoint_id",
        "endpoint_name",
        "endpoint_status",
        "os_type",
        "os_version",
        "operating_system",
        "endpoint_version",
        "ip",
        "users",
        "last_seen",
        "content_version",
        "content_status",
        "assigned_prevention_policy",
    )
    # Inventory is a candidate association. Process/network telemetry must confirm it.
    return [
        {k: e.get(k) for k in fields}
        for e in result.get("reply", {}).get("endpoints", [])
        if source_ip in e.get("ip", [])
    ]


def make_alert(alert, evidence, candidates, deployment_id, sensor_ip, lab_source):
    correlation_id = f"{deployment_id}:{evidence['sensor_id']}:{evidence['event_uid']}"
    simulation = alert["source_ip"] == lab_source
    endpoint_lines = []
    for endpoint in candidates:
        name = endpoint.get("endpoint_name") or "Unnamed endpoint"
        endpoint_id = endpoint.get("endpoint_id") or "unknown"
        status = endpoint.get("endpoint_status") or "status unknown"
        endpoint_lines.append(f"- {name} (ID {endpoint_id}; {status})")
    endpoint_text = (
        "\n".join(endpoint_lines)
        if endpoint_lines
        else "- No endpoint matched this source IP in XDR inventory."
    )
    scope = (
        "Designated lab simulator traffic"
        if simulation
        else "Source is not the designated lab simulator"
    )
    source_port = evidence.get("source_port")
    if source_port in (None, "", 0):
        source_port = (evidence.get("data") or {}).get("source_port")
    source_display = (
        f"{alert['source_ip']}:{source_port}"
        if source_port not in (None, "", 0)
        else alert["source_ip"]
    )
    description = (
        f"{scope}: a synthetic canary credential was reused against the honeypot.\n\n"
        "WHAT HAPPENED\n"
        f"{alert['title']}\n"
        f"Observed: {alert['observed_at']}\n"
        f"Source: {source_display}\n"
        f"Destination: {sensor_ip}:8080\n\n"
        "XDR INVENTORY MATCHES\n"
        f"{endpoint_text}\n"
        "Inventory matches are leads only; verify process and network telemetry before attribution or containment.\n\n"
        "ASSESSMENT\n"
        "The honeypot observed credential reuse. This evidence does not establish that an AI agent performed it. "
        "Client-supplied AI identity is unverified.\n\n"
        "INVESTIGATION\n"
        "Confirm source IP, event time and destination against XDR network telemetry. Inspect the initiating "
        "process, parent, user, command line and executable hash.\n\n"
        f"Evidence event: {evidence.get('id', 'unknown')}\n"
        f"Sensor: {evidence.get('sensor_id', 'unknown')}\n"
        f"Correlation ID: {correlation_id}"
    )
    return {
        "name": ("LAB | " if simulation else "") + alert["title"],
        "description": redact(description),
        "observation_time": int(datetime.fromisoformat(alert["observed_at"]).timestamp() * 1000),
        "issue_domain": "SECURITY",
        "category": "THREAT_INTELLIGENCE",
        "severity": alert["severity"].upper(),
        "tags": "agent-honeypot,canary-reuse" + (",authorized-lab" if simulation else ""),
        "type": "Honeypot Detection",
        "is_excluded": False,
        "is_starred": False,
        "extended_description": "A honeypot canary credential was reused. Review the readable summary, "
        "confirm XDR process and network telemetry, and validate the source before containment.",
        "custom_fields": {},
    }


class DeliveryLedger:
    """Record each outbound submission before sending; ambiguous POSTs need review."""

    def __init__(self, path, retry_rejected=False):
        self.retry_rejected = retry_rejected
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.lock = (path.with_suffix(".lock")).open("a")
        fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.db = sqlite3.connect(path)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS cursor (id INTEGER PRIMARY KEY CHECK(id=1), value INTEGER);
        INSERT OR IGNORE INTO cursor VALUES(1,0);
        CREATE TABLE IF NOT EXISTS deliveries (
          alert_id INTEGER PRIMARY KEY, status TEXT NOT NULL, payload TEXT NOT NULL,
          created_at TEXT NOT NULL, response TEXT);
        CREATE TABLE IF NOT EXISTS previous_attempts (
          alert_id INTEGER, status TEXT, payload TEXT, created_at TEXT, response TEXT);
        """)
        self.db.commit()

    def cursor(self):
        return self.db.execute("SELECT value FROM cursor WHERE id=1").fetchone()[0]

    def advance(self, value):
        with self.db:
            self.db.execute("UPDATE cursor SET value=? WHERE id=1", (value,))

    def prepare(self, alert_id, payload):
        row = self.db.execute(
            "SELECT status FROM deliveries WHERE alert_id=?", (alert_id,)
        ).fetchone()
        if row:
            if row[0] == "accepted":
                return False
            if row[0] == "rejected" and self.retry_rejected:
                with self.db:
                    self.db.execute(
                        "INSERT INTO previous_attempts SELECT * FROM deliveries WHERE alert_id=?",
                        (alert_id,),
                    )
                    self.db.execute("DELETE FROM deliveries WHERE alert_id=?", (alert_id,))
            else:
                raise RuntimeError(
                    "A prior delivery needs review; automatic duplicate submission blocked"
                )
        with self.db:
            self.db.execute(
                "INSERT INTO deliveries VALUES(?,?,?,?,NULL)",
                (
                    alert_id,
                    "sending",
                    json.dumps(payload),
                    datetime.now(UTC).isoformat(),
                ),
            )
        return True

    def finish(self, alert_id, status, response=None):
        with self.db:
            self.db.execute(
                "UPDATE deliveries SET status=?,response=? WHERE alert_id=?",
                (status, json.dumps(response) if response is not None else None, alert_id),
            )

    def close(self):
        self.db.close()
        self.lock.close()


async def forward_once(control, cortex, ledger, args):
    response = await control.get("/v1/alerts", params={"after_id": ledger.cursor(), "limit": 100})
    response.raise_for_status()
    page = response.json()
    if page.get("cursor_expired"):
        raise RuntimeError("The alert cursor expired; investigate the retention gap")
    forwarded = 0
    for alert in page["items"]:
        if alert["rule"] != "canary_reused":
            ledger.advance(alert["id"])
            continue
        response = await control.get(f"/v1/events/{alert['event_id']}")
        response.raise_for_status()
        evidence = response.json()["event"]
        candidates = await endpoint_candidates(cortex, alert["source_ip"])
        payload = make_alert(
            alert, evidence, candidates, args.deployment_id, args.sensor_ip, args.lab_source
        )
        if ledger.prepare(alert["id"], payload):
            try:
                result = await api_post(cortex, "issue", {"issue": payload})
            except httpx.HTTPStatusError as exc:
                ledger.finish(
                    alert["id"],
                    "rejected" if 400 <= exc.response.status_code < 500 else "needs_review",
                    {
                        "http_status": exc.response.status_code,
                    },
                )
                raise
            except Exception:
                # The server may have accepted a timed-out request. Never silently duplicate it.
                ledger.finish(alert["id"], "needs_review")
                raise
            ledger.finish(
                alert["id"],
                "accepted",
                {"reply": {"external_id": redact(result["reply"]["external_id"])}},
            )
            forwarded += 1
            print(
                json.dumps(
                    {
                        "status": "accepted_by_xsiam",
                        "local_alert_id": alert["id"],
                        "source_ip": alert["source_ip"],
                    }
                ),
                flush=True,
            )
        ledger.advance(alert["id"])
    return forwarded, page["has_more"]


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cortex-env-file", type=Path, required=True)
    parser.add_argument("--read-token-file", type=Path, required=True)
    parser.add_argument("--control-url", default="http://127.0.0.1:18081")
    parser.add_argument("--state-file", type=Path, required=True)
    parser.add_argument("--deployment-id", required=True)
    parser.add_argument("--sensor-ip", default="10.88.0.2")
    parser.add_argument("--lab-source", default="10.88.0.3")
    parser.add_argument("--follow", action="store_true")
    parser.add_argument(
        "--retry-rejected",
        action="store_true",
        help="Retry confirmed rejected submissions after fixing the cause",
    )
    args = parser.parse_args()
    if urlsplit(args.control_url).hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("Use a loopback SSH tunnel for the protected evidence API")
    ipaddress.ip_address(args.sensor_ip)
    ipaddress.ip_address(args.lab_source)
    ledger = DeliveryLedger(args.state_file, retry_rejected=args.retry_rejected)
    try:
        async with (
            httpx.AsyncClient(
                base_url=args.control_url,
                trust_env=False,
                timeout=15,
                headers={"Authorization": "Bearer " + args.read_token_file.read_text().strip()},
            ) as control,
            cortex_client(args.cortex_env_file) as cortex,
        ):
            while True:
                try:
                    _, more = await forward_once(control, cortex, ledger, args)
                except Exception as exc:  # noqa: BLE001 -- never log credential-bearing exceptions
                    error = {"status": "bridge_error", "error_type": type(exc).__name__}
                    if isinstance(exc, httpx.HTTPStatusError):
                        error["http_status"] = exc.response.status_code
                        error["api_path"] = exc.request.url.path
                    print(
                        json.dumps(error),
                        flush=True,
                    )
                    raise SystemExit(1) from None
                if more:
                    continue
                if not args.follow:
                    break
                await asyncio.sleep(10)
    finally:
        ledger.close()


if __name__ == "__main__":
    os.umask(0o077)
    asyncio.run(main())

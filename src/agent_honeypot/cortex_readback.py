"""Owner-only, fixed-scope Cortex XQL correlation for one local alert."""

import argparse
import asyncio
import ipaddress
import json
from datetime import datetime
from pathlib import Path

import httpx

from .xsiam import api_post, cortex_client

HOME = Path.home() / ".local/share/north-quay"
FIELDS = (
    "_time",
    "event_id",
    "agent_id",
    "agent_hostname",
    "action_local_ip",
    "action_local_port",
    "action_remote_ip",
    "action_remote_port",
    "actor_process_image_name",
    "actor_process_os_pid",
    "actor_process_image_sha256",
    "actor_effective_username",
    "causality_actor_process_image_name",
)


def network_search(alert, destination, port):
    source = ipaddress.IPv4Address(alert["source_ip"])
    sensor = ipaddress.IPv4Address(destination)
    if not 1 <= port <= 65535:
        raise ValueError("Invalid port")
    when = datetime.fromisoformat(alert["observed_at"])
    if when.tzinfo is None:
        raise ValueError("Unknown observation timezone")
    ms = int(when.timestamp() * 1000)
    return {
        "query": (
            "dataset = xdr_data "
            f'| filter action_local_ip = "{source}" and action_remote_ip = "{sensor}" '
            f"and action_remote_port = {port} "
            f"| fields {', '.join(FIELDS)} | limit 50"
        ),
        "timeframe": {"from": ms - 120000, "to": ms + 120000},
    }


async def search(client, payload):
    query_id = (await api_post(client, "xql/start_xql_query", payload))["reply"]
    if not isinstance(query_id, str) or not query_id:
        raise ValueError("Missing query ID")
    for attempt in range(10):
        if attempt:
            await asyncio.sleep(2)
        result = await api_post(
            client,
            "xql/get_query_results",
            {"query_id": query_id, "pending_flag": False, "limit": 50},
        )
        reply = result["reply"]
        if reply.get("status") in ("PENDING", "RUNNING"):
            continue
        if reply.get("status") != "SUCCESS":
            raise ValueError("Unexpected search status")
        rows = reply["results"]["data"]
        if not isinstance(rows, list):
            raise TypeError("Unexpected search data")
        return [{k: r[k] for k in FIELDS if k in r} for r in rows[:50]]
    raise TimeoutError("Query still pending")


async def investigate(control, alert_id, destination, port, secrets, execute):
    response = await control.get("/v1/alerts", params={"after_id": alert_id - 1, "limit": 1})
    response.raise_for_status()
    alerts = response.json()["items"]
    if not alerts or alerts[0]["id"] != alert_id:
        raise ValueError("Alert unavailable")
    alert = alerts[0]
    query = network_search(alert, destination, port)
    if not execute:
        return query
    config = secrets / "cortex_read.env"
    if config.stat().st_mode & 0o077:
        raise ValueError("Private file required")
    async with cortex_client(config) as client, asyncio.timeout(45):
        rows = await search(client, query)
    return {
        "alert_id": alert_id,
        "sensor_id": alert["sensor_id"],
        "observed_at": alert["observed_at"],
        "source_ip": alert["source_ip"],
        "destination": destination,
        "port": port,
        "identity": "not_established",
        "possibly_truncated": len(rows) == 50,
        "candidates": rows,
    }


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--alert", type=int, required=True)
    parser.add_argument("--destination", required=True, help="Decoy IP as seen by the client")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--execute", action="store_true", help="Submit one live XQL search")
    args = parser.parse_args()
    if args.alert < 1:
        parser.error("Choose a positive alert ID")
    secrets = HOME / "secrets"
    token = (secrets / "read_token").read_text().strip()
    async with httpx.AsyncClient(
        base_url="http://127.0.0.1:8081",
        trust_env=False,
        headers={"Authorization": "Bearer " + token},
    ) as control:
        result = await investigate(
            control, args.alert, args.destination, args.port, secrets, args.execute
        )
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except httpx.HTTPStatusError as exc:
        raise SystemExit(f"HTTP {exc.response.status_code} on {exc.request.url.path}") from None
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, httpx.HTTPError):
        raise SystemExit("Check alert, configuration, dataset access and query status.") from None

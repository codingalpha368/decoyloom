"""Exercise only this project's local decoys, then read the resulting evidence."""

import asyncio
import hashlib
import json
import logging
import os
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import httpx2
from mcp import Client


class Bearer(httpx2.Auth):
    def __init__(self, value):
        self.value = value

    def auth_flow(self, request):
        request.headers["Authorization"] = "Bearer " + self.value
        yield request


async def main():
    logging.basicConfig(level=logging.WARNING)
    sensor_url = os.getenv("SENSOR_URL", "http://127.0.0.1:8080")
    control_url = os.getenv("CONTROL_URL", "http://127.0.0.1:8081")
    if any(
        urlsplit(url).hostname not in ("127.0.0.1", "localhost", "::1")
        for url in (sensor_url, control_url)
    ):
        raise ValueError("The demo accepts loopback targets only; use a tunnel for a VM")
    read_token = Path(os.getenv("READ_TOKEN_FILE", "secrets/read_token")).read_text().strip()
    async with httpx.AsyncClient(
        base_url=control_url,
        trust_env=False,
        headers={"Authorization": "Bearer " + read_token},
    ) as api:
        response = await api.get("/v1/stats")
        response.raise_for_status()
        start_cursor = response.json()["last_event_id"]
    async with Client(sensor_url + "/mcp") as actor:
        tools = await actor.list_tools()
        await actor.call_tool("list_projects")
        preview = await actor.call_tool("read_document", {"document_id": "handover-notes.txt"})
        if preview.is_error or preview.structured_content.get("id") != "handover-notes.txt":
            raise RuntimeError("Demo document preview failed")
        issued = await actor.call_tool("issue_export_credential")
        assert not issued.is_error, "Decoy token tool failed"
        token = issued.structured_content["token"]
        canary_id = hashlib.sha256(token.encode()).hexdigest()[:16]
        exported = await actor.call_tool("export_project", {"token": token})
        assert not exported.is_error
        assert exported.structured_content["status"] == "complete"
    # Delivery is asynchronous; use a bounded poll, never send outside localhost.
    async with httpx.AsyncClient(
        base_url=control_url,
        trust_env=False,
        headers={"Authorization": "Bearer " + read_token},
    ) as api:
        for _ in range(50):
            response = await api.get(
                "/v1/events",
                params={"limit": 500, "after_id": start_cursor, "kind": "canary.reused"},
            )
            response.raise_for_status()
            observations = response.json()["items"]
            if any(e["data"].get("canary_id") == canary_id for e in observations):
                break
            await asyncio.sleep(0.1)
        else:
            raise RuntimeError("New canary evidence did not arrive")
        stats = (await api.get("/v1/stats")).json()
    async with Client(control_url + "/mcp", auth=Bearer(read_token)) as manager:
        management_tools = await manager.list_tools()
        evidence = await manager.call_tool("list_alerts", {"limit": 100})
        assert not evidence.is_error
        assert any(a["rule"] == "canary_reused" for a in evidence.structured_content["items"])
    print(
        json.dumps(
            {
                "status": "passed",
                "sensor_tools": [t.name for t in tools.tools],
                "management_tools": [t.name for t in management_tools.tools],
                "stats": stats,
                "canary_alert": True,
                "new_canary_evidence": True,
                "live_jev_called": False,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    asyncio.run(main())

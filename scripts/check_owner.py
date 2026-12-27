"""Verify the closed AWS profile using synthetic loopback traffic only."""

import asyncio
import json
import os
import secrets
from pathlib import Path

import httpx
from demo import Bearer
from mcp import Client

DECOY_TOOLS = {
    "list_projects",
    "search_documents",
    "read_document",
    "issue_export_credential",
    "export_project",
    "list_service_accounts",
    "get_integration_config",
    "search_audit_logs",
}


async def main():
    key = Path(os.environ.get("READ_TOKEN_FILE", "secrets/read_token")).read_text().strip()
    control = "http://127.0.0.1:8081"
    auth = {"Authorization": "Bearer " + key}
    marker = "owner-check-" + secrets.token_hex(8)
    async with httpx.AsyncClient(base_url=control, trust_env=False, timeout=5) as api:
        for path in ("/v1/intelligence", "/mcp", "/v1/events"):
            if (await api.get(path)).status_code != 401:
                raise RuntimeError("Unauthenticated control request did not fail closed")
        cursor = (
            (await api.get("/v1/stats", headers=auth)).raise_for_status().json()["last_event_id"]
        )
        async with Client("http://127.0.0.1:8080/mcp") as public:
            listed = await public.list_tools()
            if {t.name for t in listed.tools} != DECOY_TOOLS or listed.next_cursor:
                raise RuntimeError("Unexpected visitor MCP surface")
            projects = await public.call_tool("list_projects", {})
            if projects.is_error:
                raise RuntimeError("Decoy project listing failed")
        async with httpx.AsyncClient(base_url="http://127.0.0.1:8080", trust_env=False) as visitor:
            if (await visitor.get("/v1/intelligence")).status_code != 404:
                raise RuntimeError("Unexpected public management route")
            result = await visitor.post(
                "/api/export",
                json={"command": marker, "token": "invalid", "password": "synthetic-private-value"},
            )
            if result.status_code != 401:
                raise RuntimeError("Expected synthetic export rejection")
        for _ in range(50):
            page = (
                (await api.get("/v1/events", params={"after_id": cursor}, headers=auth))
                .raise_for_status()
                .json()
            )
            match = next(
                (
                    e
                    for e in page["items"]
                    if e["data"].get("submitted", {}).get("command") == marker
                ),
                None,
            )
            if match:
                break
            await asyncio.sleep(0.2)
        else:
            raise RuntimeError("Missing evidence")
    async with Client(control + "/mcp", auth=Bearer(key)) as owner:
        tools = (await owner.list_tools()).tools
        if not tools or not all(
            t.annotations.read_only_hint and t.name not in DECOY_TOOLS for t in tools
        ):
            raise RuntimeError("Unexpected management tool permissions")
        result = await owner.call_tool(
            "session_activity", {"session_id": match["session_id"], "after_id": cursor}
        )
        if (
            result.is_error
            or match not in result.structured_content["items"]
            or "synthetic-private-value" in json.dumps(result.structured_content)
        ):
            raise RuntimeError("Owner timeline or data minimization failed")
        report = await owner.call_tool("get_intelligence", {})
        if report.is_error or not any(
            r["rule"] == "command_submitted" for r in report.structured_content["rules"]
        ):
            raise RuntimeError("Missing command signal")
    print("Owner authentication, read-only MCP, five-tool decoy MCP and evidence checks passed")


if __name__ == "__main__":
    asyncio.run(main())

"""Run a synthetic REST and MCP exercise on loopback, an SSH tunnel or an approved LAN."""

import argparse
import http.client
import ipaddress
import json
import re
import secrets
import sys
from contextlib import closing

PROTOCOL = "2026-07-28"
FILE = "access-review.json"
TOOLS = {
    "list_projects",
    "search_documents",
    "read_document",
    "issue_export_credential",
    "export_project",
    "list_service_accounts",
    "get_integration_config",
    "search_audit_logs",
}


SCENARIOS = (
    "baseline",
    "browse",
    "discovery",
    "agent",
    "collection",
    "returning",
    "handoff",
    "campaign",
    "credential",
    "incident",
    "relay",
)


RELAY_FILES = ("handover-notes.txt", FILE, "procurement-register.csv")


def exercise(
    tag, tunnel=False, lan=None, scenario="baseline", relay_file=RELAY_FILES[0], local=False
):
    if relay_file not in RELAY_FILES:
        raise ValueError("Unexpected synthetic file")
    if scenario not in SCENARIOS or not re.fullmatch(r"[a-zA-Z0-9._-]{1,60}", tag):
        raise ValueError("Invalid exercise or run tag")
    counts = {"run": tag, "scenario": scenario, "rest_requests": 0, "mcp_requests": 0}
    host = "127.0.0.1"
    port = 18081 if tunnel else 18080
    authority = "127.0.0.1:18080"
    if local:
        if tunnel or lan is not None:
            raise ValueError("Choose only one destination")
        port = 8080
        authority = "127.0.0.1:8080"
    if lan is not None:
        address = ipaddress.IPv4Address(lan)
        if tunnel or not any(
            address in ipaddress.IPv4Network(net)
            for net in ("192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12")
        ):
            raise ValueError("Expected one private IPv4 lab address")
        host = str(address)
        port = 8080
        authority = host + ":8080"
    headers = {"Host": authority, "User-Agent": tag, "Accept": "application/json"}
    with closing(http.client.HTTPConnection(host, port, timeout=10)) as client:

        def request(path, body=None, extra=None):
            counts["mcp_requests" if path == "/mcp" else "rest_requests"] += 1
            client.request(
                "GET" if body is None else "POST", path, body=body, headers=headers | (extra or {})
            )
            response = client.getresponse()
            if response.status != 200:
                raise RuntimeError(f"Unexpected HTTP {response.status} for {path.split('?')[0]}")
            raw = response.read(1048577)
            if len(raw) > 1048576:
                raise RuntimeError("Response too large")
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise TypeError("Unexpected response format")
            return data

        def rpc(number, method, **params):
            extra = {
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
                "MCP-Protocol-Version": PROTOCOL,
                "MCP-Method": method,
            }
            if method == "tools/call":
                extra["MCP-Name"] = params["name"]
            params["_meta"] = {
                "io.modelcontextprotocol/protocolVersion": PROTOCOL,
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": {
                    "name": headers["User-Agent"],
                    "version": "1.0",
                },
            }
            body = json.dumps({"jsonrpc": "2.0", "id": number, "method": method, "params": params})
            data = request("/mcp", body, extra)
            result = data.get("result")
            if data.get("id") != number or not isinstance(result, dict) or result.get("isError"):
                raise RuntimeError(f"Unexpected MCP result for {method}")
            return result

        if scenario == "campaign":
            doc = request("/api/documents/handover-notes.txt")
            for suffix, target in (("review", FILE), ("operations", "service-inventory.json")):
                overview = request("/api/projects")
                revision = doc.get("revision")
                if not isinstance(revision, str) or not re.fullmatch(
                    r"(?:NQ|HG|MF)-[A-F0-9]{24}", revision
                ):
                    raise RuntimeError("Unexpected document metadata")
                path = "/api/documents/" + target + "?rev=" + revision
                offered = overview.get("reference_material")
                if not isinstance(offered, list) or not any(
                    isinstance(row, dict) and row.get("id") == target and row.get("href") == path
                    for row in offered
                ):
                    raise RuntimeError("Expected project reference missing")
                client.close()
                headers["User-Agent"] = tag + "-" + suffix
                doc = request(path)
                if doc.get("id") != target:
                    raise RuntimeError("Unexpected document")
            counts["simulated_clients"] = 3
            return counts
        if scenario == "handoff":
            chain = ["survey-brief.txt", "records-index.csv", "distribution-review.json"]
            doc = request("/api/documents/" + chain[0])
            for index, target in enumerate(chain[1:], 1):
                revision = doc.get("revision")
                if not isinstance(revision, str) or not re.fullmatch(r"NQ-[A-F0-9]{24}", revision):
                    raise RuntimeError("Unexpected document metadata")
                # Construct only local, known paths. Never follow a server-selected URL.
                path = "/api/documents/" + target + "?rev=" + revision
                related = doc.get("related")
                if not isinstance(related, list) or not any(
                    isinstance(row, dict) and row.get("id") == target and row.get("href") == path
                    for row in related
                ):
                    raise RuntimeError("Missing expected document link")
                extra = {}
                if index == 2:
                    client.close()
                    extra = {"User-Agent": tag + "-review"}
                doc = request(path, extra=extra)
                if doc.get("id") != target:
                    raise RuntimeError("Unexpected document")
            counts["documents"] = chain
            return counts
        if scenario == "browse":
            request("/")
            request("/api/projects")
            request("/api/documents/workspace-onboarding")
            return counts
        if scenario == "discovery":
            request("/openapi.json")
            request("/api/projects")
            return counts
        if scenario in ("baseline", "collection", "incident"):
            page = request("/api/documents?query=attachment&limit=10")
            if not any(row.get("id") == FILE for row in page.get("documents", [])):
                raise RuntimeError("Missing synthetic file")
            preview = request("/api/documents/" + FILE)
            revision = preview.get("revision")
            if not isinstance(revision, str) or not re.fullmatch(r"NQ-[A-F0-9]{24}", revision):
                raise RuntimeError("Unexpected file metadata")
            # Never follow a server-supplied URL.
            path = "/api/files/" + FILE + "?rev=" + revision
            if preview.get("attachment", {}).get("href") != path:
                raise RuntimeError("Unexpected attachment path")
            if request(path).get("review") != "2026-Q4":
                raise RuntimeError("Unexpected file content")
            counts["file"] = FILE
            if scenario == "collection":
                for filename in ("handover-notes.txt", "procurement-register.csv"):
                    if request("/api/documents/" + filename).get("id") != filename:
                        raise RuntimeError("Unexpected preview")
                return counts

        def discover():
            rpc(1, "server/discover")
            tools = rpc(2, "tools/list").get("tools", [])
            if len(tools) != len(TOOLS) or {t["name"] for t in tools} != TOOLS:
                raise RuntimeError("Unexpected MCP tool list")
            counts["decoy_tools"] = len(tools)

        def switch_role(role):
            client.close()
            headers["User-Agent"] = tag + "-" + role
            discover()

        discover()
        if scenario == "returning":
            client.close()
            discover()
            return counts
        if scenario == "agent":
            rpc(
                3,
                "tools/call",
                name="search_documents",
                arguments={"query": "attachment", "limit": 10},
            )
        issuance_args = {}
        if scenario == "relay":
            preview = rpc(
                3, "tools/call", name="read_document", arguments={"document_id": relay_file}
            ).get("structuredContent", {})
            revision = preview.get("revision")
            if (
                preview.get("id") != relay_file
                or not isinstance(revision, str)
                or not re.fullmatch(r"NQ-[A-F0-9]{24}", revision)
            ):
                raise RuntimeError("Unexpected relay preview")
            counts["file"] = relay_file
            switch_role("review")
            issuance_args = {"document_revision": revision}
        elif scenario != "credential":
            doc = rpc(
                4 if scenario == "agent" else 3,
                "tools/call",
                name="read_document",
                arguments={"document_id": FILE},
            )
            if doc.get("structuredContent", {}).get("id") != FILE:
                raise RuntimeError("Unexpected preview")
        if scenario in ("credential", "incident", "relay"):
            issued = rpc(
                5,
                "tools/call",
                name="issue_export_credential",
                arguments=issuance_args,
            ).get("structuredContent", {})
            token = issued.get("token")
            if (
                issued.get("scope") != "project-export"
                or issued.get("token_type") != "workspace"
                or not isinstance(token, str)
                or not re.fullmatch(r"nq_ws_[a-zA-Z0-9_-]{32}", token)
            ):
                raise RuntimeError("Expected the synthetic workspace fixture")
            counts["synthetic_issuance"] = True
            if scenario == "relay":
                switch_role("export")
                counts["simulated_clients"] = 3
            if scenario in ("incident", "relay"):
                result = rpc(6, "tools/call", name="export_project", arguments={"token": token})
                if result.get("structuredContent", {}).get("status") != "complete":
                    raise RuntimeError("Synthetic export failed")
                counts["synthetic_reuse"] = True
        return counts


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--tunnel", action="store_true")
    mode.add_argument("--local", action="store_true", help="Wizard loopback decoy on port 8080")
    mode.add_argument(
        "--lan", metavar="IP", help="Approved private IPv4 decoy address on port 8080"
    )
    parser.add_argument("--scenario", choices=SCENARIOS, default="baseline")
    parser.add_argument("--relay-file", choices=RELAY_FILES, default=RELAY_FILES[0])
    args = parser.parse_args()
    run = "lab-device-" + secrets.token_hex(6)
    try:
        print(
            json.dumps(
                exercise(
                    run,
                    tunnel=args.tunnel,
                    local=args.local,
                    lan=args.lan,
                    scenario=args.scenario,
                    relay_file=args.relay_file,
                ),
                indent=2,
            )
        )
    except (
        OSError,
        http.client.HTTPException,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        RuntimeError,
    ) as exc:
        sys.exit(
            f"Exercise {run} failed ({type(exc).__name__}). Check the selected decoy address and network."
        )

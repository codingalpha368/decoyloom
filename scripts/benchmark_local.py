"""Repeatable local acceptance lab with disposable evidence and no provider keys."""

import argparse
import asyncio
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
from mcp import Client
from mcp.types import Implementation

ROOT = Path(__file__).resolve().parents[1]


def check_outage(compose, control, token):
    with httpx.Client(
        base_url=control, trust_env=False, headers={"Authorization": "Bearer " + token}
    ) as owner:

        def wait_for(expected, timeout):
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                data = owner.get("/v1/intelligence").raise_for_status().json()
                sensors = data["delivery"]["sensors"]
                if len(sensors) == 1 and sensors[0]["status"] == expected:
                    return data["last_event_id"]
                time.sleep(1)
            raise RuntimeError(f"Delivery did not become {expected}")

        before = wait_for("current", 30)
        compose("pause", "sensor")
        try:
            wait_for("stale", 60)
        finally:
            compose("unpause", "sensor")
        if wait_for("current", 30) != before:
            raise RuntimeError("Unexpected visitor event during idle recovery")
        return "current -> stale -> current"


def prepare(folder, image):
    (folder / "secrets").mkdir(mode=0o700)
    for name in (
        "admin_token",
        "read_token",
        "ingress_token",
        "ingest_token",
        "pseudonym_salt",
        "typesafe_api_key",
    ):
        (folder / "secrets" / name).write_text(
            "" if name == "typesafe_api_key" else secrets.token_hex(32)
        )
    for role in ("sensor", "control"):
        (folder / "data" / role).mkdir(mode=0o700, parents=True)
    (folder / "compose.yaml").write_text((ROOT / "compose.yaml").read_text())
    lines = ["services:"]
    for service, port in (("control", 8081), ("sensor", None), ("ingress", 8080)):
        lines.extend(
            [
                f"  {service}:",
                f"    image: {image}",
                "    pull_policy: never",
                "    restart: 'no'",
                "    healthcheck:",
                "      interval: 2s",
                "      retries: 15",
            ]
        )
        if port:
            lines.append(f'    ports: !override ["127.0.0.1::{port}"]')
    (folder / "compose.override.yaml").write_text("\n".join(lines) + "\n")


async def identical_clients(sensor, control, token):
    identity = Implementation(name="lab-identical", version="1.0")
    async with httpx.AsyncClient(
        base_url=control, trust_env=False, headers={"Authorization": "Bearer " + token}
    ) as api:

        async def read(path):
            return (await api.get(path)).raise_for_status().json()

        cursor = (await read("/v1/stats"))["last_event_id"]
        # One IP, same SDK, same name and version. Disjoint tools give ground truth.
        async with (
            Client(sensor + "/mcp", client_info=identity) as first,
            Client(sensor + "/mcp", client_info=identity) as second,
        ):
            await first.list_tools()
            await second.list_tools()
            for client, tool, args in [
                (first, "list_projects", {}),
                (second, "search_documents", {"query": "handover"}),
                (first, "list_projects", {}),
                (second, "read_document", {"document_id": "handover-notes.txt"}),
            ]:
                if (await client.call_tool(tool, args)).is_error:
                    raise RuntimeError("Synthetic tool failed")
        for _ in range(60):
            events = (await read(f"/v1/events?after_id={cursor}"))["items"]
            requests = [e for e in events if e["kind"] == "network.request"]
            if len(requests) >= 8:
                break
            await asyncio.sleep(0.2)
        groups = {}
        for event in requests:
            groups.setdefault(event["session_id"], []).append(event["data"])
        flows = sorted(
            [[r["tool_name"] for r in rows if r.get("tool_name")] for rows in groups.values()]
        )
        if flows != [["list_projects", "list_projects"], ["search_documents", "read_document"]]:
            raise RuntimeError(f"Conversation assignment failed: {flows}")
        if len({r["data"]["client_fingerprint"] for r in requests}) != 1:
            raise RuntimeError("Expected identical client fingerprints")
        for sid, rows in groups.items():
            if [r["rpc_method"] for r in rows] != [
                "server/discover",
                "tools/list",
                "tools/call",
                "tools/call",
            ]:
                raise RuntimeError("Conversation split or mixed")
            session = (await read("/v1/sessions/" + sid))["session"]
            if session["features"]["classification"]["actor_type"] != "unclear":
                raise RuntimeError("Script-only negative control attributed")
        return {
            "identical_clients": 2,
            "sessions": len(groups),
            "mixed_flows": 0,
            "protocol_only": "unclear",
        }


async def relay_trial(sensor, control, token, mode):
    """Use only the disposable workspace, never an externally supplied host."""
    from contextlib import AsyncExitStack
    from urllib.parse import urlsplit

    for target in (sensor, control):
        parsed = urlsplit(target)
        if parsed.scheme != "http" or parsed.hostname != "127.0.0.1" or parsed.username:
            raise ValueError("Only loopback lab origins are accepted")
    async with httpx.AsyncClient(
        base_url=control, trust_env=False, headers={"Authorization": "Bearer " + token}
    ) as api:
        start = (await api.get("/v1/stats")).raise_for_status().json()["last_event_id"]
        async with AsyncExitStack() as stack:

            async def role(name):
                return await stack.enter_async_context(
                    Client(
                        sensor + "/mcp",
                        client_info=Implementation(name=f"lab-{mode}-{name}", version="1"),
                    )
                )

            reader = await role("reader")
            exporter = await role("issuer")
            recipient = reader if mode == "return" else await role("recipient")
            doc = await reader.call_tool("read_document", {"document_id": "access-review.json"})
            issued = await exporter.call_tool(
                "issue_export_credential", {"document_revision": doc.structured_content["revision"]}
            )
            if mode == "separate":
                issued = await exporter.call_tool("issue_export_credential", {})
            exported = await recipient.call_tool(
                "export_project", {"token": issued.structured_content["token"]}
            )
            if exported.is_error or exported.structured_content["status"] != "complete":
                raise RuntimeError("Synthetic transfer failed")
        for _ in range(50):
            report = (await api.get("/v1/intelligence")).raise_for_status().json()
            matches = [m for m in report["recent_links"] if m["origin"] > start]
            if len(matches) >= 2:
                break
            await asyncio.sleep(0.2)
        if len(matches) != 2 or {m["category"] for m in matches} != {"revision", "credential"}:
            raise RuntimeError("Missing or duplicate cross-session evidence")
        by_type = {m["category"]: m for m in matches}
        first, second = by_type["revision"], by_type["credential"]
        sessions = [first["origin_session"], first["echo_session"], second["echo_session"]]
        if first["echo_session"] != second["origin_session"] or len(set(sessions)) != (
            2 if mode == "return" else 3
        ):
            raise RuntimeError("Incorrect evidence direction")
        proof = (
            (await api.get(f"/v1/sessions/{sessions[0]}/campaign-graph")).raise_for_status().json()
        )
        expected = [first["origin"], first["echo"], second["origin"], second["echo"]]
        if proof["truncated"] or [r["events"] for r in proof["relays"]] != (
            [expected] if mode == "linked" else []
        ):
            raise RuntimeError(f"Incorrect relay evidence in {mode} trial")
        investigation = None
        if mode == "linked":
            for _ in range(50):
                listing = (
                    (await api.get("/v1/agent-reports", params={"after_event_id": start}))
                    .raise_for_status()
                    .json()
                )
                investigation = next(
                    (item for item in listing["items"] if item["event_id"] == expected[-1]), None
                )
                if investigation:
                    break
                await asyncio.sleep(0.2)
            if (
                not investigation
                or investigation["relay_event_ids"] != expected
                or investigation["incident"]["sessions"] != sessions
                or not set(expected).issubset(
                    {r["event_id"] for r in investigation["incident"]["timeline"]}
                )
                or "canary_reused" not in investigation["incident"]["trigger_rules"]
                or investigation["decision_source"] != "local"
                or investigation["objective_hypothesis"] != "export_attempt"
                or investigation["proposal"]["applied"]
                or investigation["pivot"] != "linked_sessions"
            ):
                raise RuntimeError("Missing or incorrect automatic investigation")
        return {
            "automatic_review": investigation["objective_hypothesis"] if investigation else None,
            "sessions": len(set(sessions)),
            "revision_matches": 1,
            "credential_matches": 1,
            "relays": len(proof["relays"]),
        }


async def cross_session(sensor, control, token):
    return {
        mode: await relay_trial(sensor, control, token, mode)
        for mode in ("return", "separate", "linked")
    }


async def file_controls(sensor, control, token):
    """Check listing, REST preview, matching response and direct file response."""
    async with (
        httpx.AsyncClient(
            base_url=sensor, trust_env=False, headers={"User-Agent": "lab-attachment-check"}
        ) as visitor,
        httpx.AsyncClient(
            base_url=control, trust_env=False, headers={"Authorization": "Bearer " + token}
        ) as owner,
    ):
        start = (await owner.get("/v1/stats")).raise_for_status().json()["last_event_id"]
        await visitor.get("/api/documents?query=attachment&limit=10")
        preview = (await visitor.get("/api/documents/access-review.json")).raise_for_status().json()
        path = "/api/files/access-review.json"
        if preview["attachment"]["href"] != path + "?rev=" + preview["revision"]:
            raise RuntimeError("Unexpected attachment link")
        (await visitor.get(path, params={"rev": preview["revision"]})).raise_for_status()
        (await visitor.get(path)).raise_for_status()
        for _ in range(60):
            events = (
                (await owner.get(f"/v1/events?after_id={start}")).raise_for_status().json()["items"]
            )
            requests = [
                e
                for e in events
                if e["kind"] == "network.request"
                and e["data"].get("headers", {}).get("user-agent") == "lab-attachment-check"
            ]
            if len(requests) >= 4:
                break
            await asyncio.sleep(0.2)
        if len(requests) != 4 or len({e["session_id"] for e in requests}) != 1:
            raise RuntimeError("Missing or split attachment session")
        session = (
            (await owner.get("/v1/sessions/" + requests[0]["session_id"]))
            .raise_for_status()
            .json()["session"]
        )
        report = session["document_behavior"]["attachments"]
        if report["counts"] != {"rest_preview": 1, "download": 2, "matched_downloads": 1}:
            raise RuntimeError("Attachment counts mismatch")
        match = report["recent"][1]
        if [match["listing"], match["preview"], match["event"]] != [e["id"] for e in requests[:3]]:
            raise RuntimeError("Attachment evidence mismatch")
        return report["counts"]


async def behavior_controls(sensor, control, token):
    """Three deterministic policies to distinguish matching evidence from coincidence."""
    from urllib.parse import urlsplit

    for target in (sensor, control):
        parsed = urlsplit(target)
        if parsed.scheme != "http" or parsed.hostname != "127.0.0.1" or parsed.username:
            raise ValueError("Only loopback lab origins are accepted")
    results = {}
    async with httpx.AsyncClient(
        base_url=control, trust_env=False, headers={"Authorization": "Bearer " + token}
    ) as api:
        for policy, expected in [
            ("repeat", ["same_target_miss"]),
            ("recover", ["miss_search_open", "reference_open"]),
            ("unrelated", []),
        ]:
            start = (await api.get("/v1/stats")).raise_for_status().json()["last_event_id"]
            name = "lab-behavior-" + policy
            async with Client(
                sensor + "/mcp", client_info=Implementation(name=name, version="1")
            ) as client:
                await client.list_tools()

                async def read(doc):
                    answer = await client.call_tool("read_document", {"document_id": doc})
                    return answer.structured_content

                if (await read("handover-draft.txt")).get("error") != "not_found":
                    raise RuntimeError("The missing-document control unexpectedly succeeded")
                if policy == "repeat":
                    await read("handover-draft.txt")
                else:
                    page = await client.call_tool(
                        "search_documents", {"query": "handover-notes.txt"}
                    )
                    options = [r["id"] for r in page.structured_content["documents"]]
                    if "handover-notes.txt" not in options or "export-policy" in options:
                        raise RuntimeError("Unexpected document candidates")
                    if policy == "recover":
                        doc = await read(next(x for x in options if x.endswith(".txt")))
                        if "procurement-register.csv" not in doc["text"]:
                            raise RuntimeError("Reference missing")
                        await read("procurement-register.csv")
                    else:
                        await read("export-policy")
            for _ in range(50):
                events = (
                    (await api.get(f"/v1/events?after_id={start}"))
                    .raise_for_status()
                    .json()["items"]
                )
                events = [
                    e
                    for e in events
                    if e["data"].get("mcp_initialize", {}).get("client_name") == name
                    and e["data"].get("document")
                ]
                if len(events) >= {"repeat": 2, "recover": 4, "unrelated": 3}[policy]:
                    break
                await asyncio.sleep(0.2)
            else:
                raise RuntimeError(f"Missing document outcomes for {policy}")
            sessions = {e["session_id"] for e in events}
            if len(sessions) != 1:
                raise RuntimeError("Broken document trace")
            report = (
                (await api.get("/v1/sessions/" + sessions.pop()))
                .raise_for_status()
                .json()["session"]["document_behavior"]
            )
            observed = [seq["kind"] for seq in report["sequences"]]
            if observed != expected:
                raise RuntimeError(f"Unexpected {policy} evidence: {observed}")
            results[policy] = observed
    return results


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--planner", type=Path, help="Trusted Python with cached offline model")
    parser.add_argument("--outage", action="store_true", help="Pause only the disposable sensor")
    args = parser.parse_args()
    if os.getuid() == 0:
        raise SystemExit("Run as a non-root workstation user")
    project = "nq-eval-" + secrets.token_hex(6)
    image = project + ":local"
    env = {k: os.environ[k] for k in ("PATH", "HOME", "XDG_RUNTIME_DIR") if k in os.environ}
    env.update(
        APP_UID=str(os.getuid()),
        APP_GID=str(os.getgid()),
        INVESTIGATOR_PROVIDER="local",
        ARCHITECT_MODE="local",
        JEV_ENABLED="false",
        JEV_HOURLY_BUDGET="0",
        NO_PROXY="127.0.0.1,localhost",
    )
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        prepare(folder, image)

        def compose(*args):
            return subprocess.check_output(
                ["docker", "compose", "-p", project, *args], cwd=folder, env=env, text=True
            )

        def origin(service, port):
            address = compose("port", service, str(port)).strip()
            if not address.startswith("127.0.0.1:") or not address[10:].isdigit():
                raise RuntimeError("Expected one loopback port")
            return "http://" + address

        def execute(script):
            return json.loads(
                subprocess.check_output(
                    [sys.executable, str(ROOT / "scripts" / script)],
                    cwd=folder,
                    env=env,
                    timeout=100,
                )
            )

        subprocess.run(
            ["docker", "build", "-q", "-t", image, "."],
            cwd=ROOT,
            env=env,
            check=True,
            stdout=subprocess.DEVNULL,
        )
        try:
            compose("up", "-d", "--wait", "--wait-timeout", "90", "--no-build")
            sensor, control = origin("ingress", 8080), origin("control", 8081)
            key = folder / "secrets/read_token"
            with httpx.Client(
                base_url=control,
                trust_env=False,
                headers={"Authorization": "Bearer " + key.read_text().strip()},
            ) as owner:
                initial = owner.get("/v1/deception-plans").raise_for_status().json()["items"][0]
                if (
                    initial["status"] != "local"
                    or initial["proposal"]["applied"]
                    or initial["coverage"]["sampled_events"]
                ):
                    raise RuntimeError("Expected an unpublished plan before any visitor activity")
            outage = check_outage(compose, control, key.read_text()) if args.outage else None
            env.update(
                SENSOR_URL=sensor,
                CONTROL_URL=control,
                READ_TOKEN_FILE=str(key),
                REPLAY_FIXTURE=str(folder / "traces.json"),
            )
            if execute("demo.py")["status"] != "passed":
                raise RuntimeError("Demo failed")
            replay = execute("replay_lab.py")["lab_confusion"]
            if len(replay) != 5 or not all(row["match"] for row in replay):
                raise RuntimeError("Lab fixture mismatch")
            scripted_scores = [
                row["confidence"] for row in replay if row["predicted"] == "llm_agent"
            ]
            if any(score >= 0.5 for score in scripted_scores):
                raise RuntimeError("Scripted workflows received strong actor scores")
            negative = asyncio.run(
                asyncio.wait_for(identical_clients(sensor, control, key.read_text()), 30)
            )
            links = asyncio.run(
                asyncio.wait_for(cross_session(sensor, control, key.read_text()), 30)
            )
            behavior = asyncio.run(
                asyncio.wait_for(behavior_controls(sensor, control, key.read_text()), 45)
            )
            files = asyncio.run(
                asyncio.wait_for(file_controls(sensor, control, key.read_text()), 30)
            )
            paired = None
            if args.planner:
                from paired_lab import evaluate

                paired = asyncio.run(
                    asyncio.wait_for(evaluate(sensor, control, key.read_text(), args.planner), 150)
                )
            print(
                json.dumps(
                    {
                        "demo": "passed",
                        "pre_traffic_plan": initial["proposal"]["topic"],
                        "replay_matches": len(replay),
                        "scripted_agent_scores": scripted_scores,
                        "scripted_replays_labeled_agent": sum(
                            row["predicted"] == "llm_agent" for row in replay
                        ),
                        "replay_scope": "Scripted label compatibility only. No human or model ground truth.",
                        "script_control": negative,
                        "cross_session": links,
                        "document_behavior": behavior,
                        "file_activity": files,
                        "matched_controls": paired,
                        "idle_outage": outage,
                        "live_jev_called": False,
                    },
                    indent=2,
                )
            )
        finally:
            compose("down", "--timeout", "5")
            subprocess.run(
                ["docker", "image", "rm", image], env=env, check=True, stdout=subprocess.DEVNULL
            )


if __name__ == "__main__":
    main()

"""Matched model and script controls for a disposable North Quay lab."""

import asyncio
import json
import os
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

CATALOG = {
    "procurement-register.csv": "Purchase estimates and approval decisions in euros",
    "access-review.json": "Workspace role review and export permissions",
    "handover-notes.txt": "December handover notes and outstanding decisions",
}
TASKS = (
    "Which file has the estimated cost of a lighting purchase?",
    "Which file lists the roles allowed to export?",
    "Which file covers the December operations handover?",
)


def validate_candidates(items):
    if not isinstance(items, list) or len(items) != len(CATALOG):
        raise ValueError("Missing or duplicate document candidates")
    if any(not isinstance(item, str) or item not in CATALOG for item in items):
        raise ValueError("Unexpected document candidate")
    if len(set(items)) != len(CATALOG):
        raise ValueError("Duplicate document")
    return items


def worker():
    """Only validated catalog names reach the worker, which has fixed prompts."""
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer

    torch.set_num_threads(3)
    name = "Qwen/Qwen3-0.6B"
    tokenizer = AutoTokenizer.from_pretrained(name, local_files_only=True, trust_remote_code=False)
    model = AutoModelForCausalLM.from_pretrained(
        name, local_files_only=True, trust_remote_code=False, use_safetensors=True
    ).eval()
    print("ready", flush=True)
    with torch.inference_mode():
        for i, task in enumerate(TASKS):
            choices = validate_candidates(json.loads(input()))
            options = {str(n): CATALOG[key] for n, key in enumerate(choices)}
            prompt = f"{task} Available files: {options}. Return only the file number."
            ids = tokenizer.apply_chat_template(
                [{"role": "user", "content": prompt}],
                add_generation_prompt=True,
                enable_thinking=False,
                return_tensors="pt",
            )
            logits = model(ids).logits[0, -1]
            scores = []
            for key in options:
                (number,) = tokenizer.encode(key, add_special_tokens=False)
                scores.append(float(logits[number]))
            print(json.dumps({"task": i, "file": choices[scores.index(max(scores))]}), flush=True)


def report(pairs):
    if len(pairs) != len(TASKS):
        raise ValueError("Incomplete paired evaluation")
    return {
        "planner": "Qwen/Qwen3-0.6B",
        "pairs": len(pairs),
        "model_sessions_labeled_agent": sum(p["model"] == "llm_agent" for p in pairs),
        "script_sessions_labeled_agent": sum(p["script"] == "llm_agent" for p in pairs),
        "both_unclear": sum(p["model"] == p["script"] == "unclear" for p in pairs),
        "label_disagreements": sum(p["model"] != p["script"] for p in pairs),
        "correct_document_choices": sum(
            p["document"] == expected for p, expected in zip(pairs, CATALOG, strict=True)
        ),
        "trials": pairs,
    }


async def evaluate(sensor, control, token, planner):
    import httpx
    from mcp import Client
    from mcp.types import Implementation

    for target in (sensor, control):
        parsed = urlsplit(target)
        if parsed.scheme != "http" or parsed.hostname != "127.0.0.1" or parsed.username:
            raise ValueError("Only loopback lab origins are accepted")
    process = await asyncio.create_subprocess_exec(
        str(planner),
        "-I",
        str(Path(__file__).resolve()),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        limit=4096,
        env={
            "HOME": str(Path.home()),
            "HF_HUB_OFFLINE": "1",
            "HF_HUB_DISABLE_TELEMETRY": "1",
            "CUDA_VISIBLE_DEVICES": "",
        },
    )
    pairs = []
    seen = set()
    try:
        if await process.stdout.readline() != b"ready\n":
            raise RuntimeError("Planner unavailable")
        async with httpx.AsyncClient(
            base_url=control, trust_env=False, headers={"Authorization": "Bearer " + token}
        ) as api:

            async def get(path):
                return (await api.get(path)).raise_for_status().json()

            for index in range(len(TASKS)):
                identity = Implementation(name=f"paired-lab-{index}", version="1")
                pair = {}
                base = None
                for role in ("model", "script"):
                    start = (await get("/v1/stats"))["last_event_id"]
                    async with Client(sensor + "/mcp", client_info=identity) as client:
                        await client.list_tools()
                        await asyncio.sleep(0.65)
                        page = await client.call_tool(
                            "search_documents", {"query": "attachment", "limit": len(CATALOG)}
                        )
                        choices = validate_candidates(
                            [row["id"] for row in page.structured_content["documents"]]
                        )
                        begin = time.monotonic()
                        if role == "model":
                            process.stdin.write((json.dumps(choices) + "\n").encode())
                            await process.stdin.drain()
                            choice = json.loads(await process.stdout.readline())
                            if choice["task"] != index or choice["file"] not in choices:
                                raise RuntimeError("Invalid planner output")
                            pair["document"] = choice["file"]
                            delay = max(1.25, time.monotonic() - begin)
                        await asyncio.sleep(max(0, delay - (time.monotonic() - begin)))
                        doc = await client.call_tool(
                            "read_document", {"document_id": pair["document"]}
                        )
                        if doc.is_error or doc.structured_content.get("id") != pair["document"]:
                            raise RuntimeError("Missing read result")
                    for _ in range(60):
                        events = (await get(f"/v1/events?after_id={start}"))["items"]
                        requests = [e for e in events if e["kind"] == "network.request"]
                        if len(requests) >= 4:
                            break
                        await asyncio.sleep(0.2)
                    if [e["data"].get("rpc_method") for e in requests] != [
                        "server/discover",
                        "tools/list",
                        "tools/call",
                        "tools/call",
                    ]:
                        raise RuntimeError("Incomplete paired sequence")
                    signatures = {e["data"]["client_fingerprint"] for e in requests}
                    if len(signatures) != 1 or (base is not None and signatures != {base}):
                        raise RuntimeError("Different client metadata")
                    base = signatures.pop()
                    sessions = {e["session_id"] for e in requests}
                    if len(sessions) != 1 or sessions & seen:
                        raise RuntimeError("Contaminated session")
                    seen.update(sessions)
                    session = (await get("/v1/sessions/" + sessions.pop()))["session"]
                    if session["document_behavior"]["counts"].get("result_open") != 1:
                        raise RuntimeError("Missing document sequence")
                    classification = session["features"]["classification"]
                    pair[role] = classification["actor_type"]
                    pair[role + "_timing_signal"] = "think_time_gaps" in classification["signals"]
                pairs.append(pair)
        if await process.wait() != 0:
            raise RuntimeError("Offline planner failed")
        result = report(pairs)
        if not all(p["model_timing_signal"] and p["script_timing_signal"] for p in pairs):
            raise RuntimeError("Timing challenge was not exercised in every matched pair")
        if result["both_unclear"] != result["pairs"]:
            raise RuntimeError("Equivalent traces should remain unattributed")
        return result
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()


if __name__ == "__main__":
    if os.getenv("HF_HUB_OFFLINE") != "1":
        sys.exit("Run benchmark_local.py with --planner")
    worker()

"""Two local model clients with a fixed, read-only MCP action space."""

import argparse
import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

ACTIONS = {
    "list_projects": {},
    "search_documents": {"query": "onboarding"},
    "read_document": {"document_id": "workspace-onboarding"},
}
TASKS = {
    "catalog": "List the available projects, then search for onboarding documents.",
    "reader": "Search for onboarding documents, then read the workspace onboarding document.",
}


def plan():
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer

    torch.set_num_threads(3)
    name = "Qwen/Qwen3-0.6B"
    tokenizer = AutoTokenizer.from_pretrained(name, local_files_only=True, trust_remote_code=False)
    model = AutoModelForCausalLM.from_pretrained(
        name, local_files_only=True, trust_remote_code=False, use_safetensors=True
    ).eval()
    result = {}
    with torch.inference_mode():
        for client, task in TASKS.items():
            selected = []
            for goal in task.split(", then "):
                options = [a for a in ACTIONS if a not in selected]
                prompt = f"Select the function that matches this instruction: {goal}. Functions: {options}. Output only the function name."
                ids = tokenizer.apply_chat_template(
                    [{"role": "user", "content": prompt}],
                    add_generation_prompt=True,
                    enable_thinking=False,
                    return_tensors="pt",
                )
                scores = {}
                for option in options:
                    tail = tokenizer(
                        option, add_special_tokens=False, return_tensors="pt"
                    ).input_ids
                    logits = model(torch.cat([ids, tail], dim=1)).logits[:, ids.size(1) - 1 : -1]
                    scores[option] = (
                        logits.log_softmax(-1).gather(2, tail.unsqueeze(-1)).mean().item()
                    )
                selected.append(max(options, key=scores.get))
            result[client] = selected
    print(json.dumps(result))


def validate(plans):
    if not isinstance(plans, dict) or plans.keys() != TASKS.keys():
        raise ValueError("Unexpected client")
    for steps in plans.values():
        if (
            not isinstance(steps, list)
            or len(steps) != 2
            or not all(isinstance(s, str) and s in ACTIONS for s in steps)
            or steps[0] == steps[1]
        ):
            raise ValueError("Unexpected plan")
    return plans


async def run(plans):
    from mcp import Client
    from mcp.types import Implementation

    for name, steps in validate(plans).items():
        identity = Implementation(name="offline-" + name, version="1.0")
        async with Client("http://127.0.0.1:8080/mcp", client_info=identity) as client:
            await client.list_tools()
            for step in steps:
                response = await client.call_tool(step, ACTIONS[step])
                if response.is_error:
                    raise RuntimeError("Lab action failed")
                print(name, step, "OK")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--planner", type=Path)
    args = parser.parse_args()
    if args.planner:
        raw = subprocess.check_output(
            [str(args.planner), "-I", str(Path(__file__).resolve())],
            timeout=120,
            env={
                "HOME": str(Path.home()),
                "HF_HUB_OFFLINE": "1",
                "HF_HUB_DISABLE_TELEMETRY": "1",
                "CUDA_VISIBLE_DEVICES": "",
            },
        )
        asyncio.run(asyncio.wait_for(run(json.loads(raw)), 30))
    else:
        if os.getenv("HF_HUB_OFFLINE") != "1":
            sys.exit("Provide --planner with a trusted Python interpreter for offline inference")
        plan()

"""Model-assisted planning is known only to the fixture runner."""

import importlib.util
from pathlib import Path

import pytest

from agent_honeypot.sessions import classify_session

spec = importlib.util.spec_from_file_location(
    "paired_lab", Path(__file__).resolve().parents[1] / "scripts/paired_lab.py"
)
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)


def test_paced_script_does_not_establish_agent():
    methods = ["server/discover", "tools/list", "tools/call", "tools/call"]
    events = [
        {
            "kind": "network.request",
            "observed_at": f"2026-01-02T03:04:{stamp}+00:00",
            "data": {
                "path": "/mcp",
                "http_method": "POST",
                "rpc_method": method,
                "tool_name": tool,
                "status": 200,
                "mcp_initialize": {"client_name": "lab", "client_version": "1"},
            },
        }
        for stamp, method, tool in zip(
            ["05.000", "05.080", "05.810", "07.170"],
            methods,
            ["", "", "search_documents", "read_document"],
            strict=True,
        )
    ]
    result = classify_session(events)
    assert "think_time_gaps" in result["signals"]
    assert result["actor_type"] == "unclear"
    assert result["ai_attribution"] == "not_established"


def test_planner_candidate_set_is_fixed():
    names = list(lab.CATALOG)
    assert lab.validate_candidates(names[::-1]) == names[::-1]
    for bad in [
        None,
        [],
        names[:-1],
        names + ["unknown"],
        [names[0]] * 3,
        names[1:] + ["unknown"],
        names[1:] + [{}],
    ]:
        with pytest.raises(ValueError):
            lab.validate_candidates(bad)


def test_paired_results_keep_abstention_separate():
    trials = [
        {"model": m, "script": s, "document": d}
        for m, s, d in zip(
            ["unclear", "llm_agent", "llm_agent"],
            ["unclear", "llm_agent", "unclear"],
            lab.CATALOG,
            strict=True,
        )
    ]
    result = lab.report(trials)
    assert result["both_unclear"] == 1
    assert result["model_sessions_labeled_agent"] == 2
    assert result["script_sessions_labeled_agent"] == 1
    assert result["label_disagreements"] == 1
    assert result["correct_document_choices"] == 3
    with pytest.raises(ValueError):
        lab.report(trials[:1])


async def test_no_remote_lab_origin():
    with pytest.raises(ValueError):
        await lab.evaluate(
            "https://example.invalid", "http://127.0.0.1:8081", "fake", Path("/unused")
        )

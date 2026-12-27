"""Classifier checks against saved Compose lab replays."""

import json
from pathlib import Path

from agent_honeypot.sessions import classify_session

FIXTURE = Path(__file__).parent / "fixtures" / "lab_replays.json"


def load_payload():
    payload = json.loads(FIXTURE.read_text())
    assert payload["source"] == "authorized local Compose lab replay"
    return payload


def load_traces():
    return load_payload()["traces"]


def test_lab_replay_fixture_has_labeled_clients_and_nat_split():
    payload = load_payload()
    traces = payload["traces"]
    assert {trace["lab_client"] for trace in traces} == {
        "human",
        "scripted_scanner",
        "llm_agent",
        "llm_agent_shared_nat",
        "llm_agent_same_name",
    }
    blob = FIXTURE.read_text()
    assert "nq_ws_" not in blob
    assert "Bearer " not in blob
    split = payload["nat_split"]
    assert split["client_names"] == ["lab-mcp-north", "lab-mcp-quay", "lab-mcp-north"]
    assert split["client_versions"] == ["1.0.0", "1.0.0", "2.0.0"]
    assert len(set(split["session_ids"])) == 3
    assert len(set(split["fingerprints"])) == 3
    assert "not a live model" in payload["note"]


def test_classifier_matches_saved_lab_replays():
    rows = []
    expected_actor = {
        "human": "human",
        "scripted_scanner": "scripted_scanner",
        "llm_agent": "llm_agent",
        "llm_agent_shared_nat": "llm_agent",
        "llm_agent_same_name": "llm_agent",
    }
    expected_label = {
        "human": "human",
        "scripted_scanner": "scripted scanner",
        "llm_agent": "likely LLM agent",
        "llm_agent_shared_nat": "likely LLM agent",
        "llm_agent_same_name": "likely LLM agent",
    }
    for trace in load_traces():
        result = classify_session(trace["events"])
        rows.append((trace["lab_client"], result["actor_type"], result["label"]))
        assert result["ai_attribution"] == "not_established"
        assert result["model_attribution"] == "not_established"
        assert result["actor_type"] == expected_actor[trace["lab_client"]]
        think = (result.get("features") or {}).get("think_timing") or {}
        if str(trace["lab_client"]).startswith("llm_agent"):
            assert "think_time_gaps" in result["signals"]
            assert think.get("median_interval_ms", 0) >= 400
    assert rows == [
        ("human", "human", expected_label["human"]),
        ("scripted_scanner", "scripted_scanner", expected_label["scripted_scanner"]),
        ("llm_agent", "llm_agent", expected_label["llm_agent"]),
        ("llm_agent_shared_nat", "llm_agent", expected_label["llm_agent_shared_nat"]),
        ("llm_agent_same_name", "llm_agent", expected_label["llm_agent_same_name"]),
    ]

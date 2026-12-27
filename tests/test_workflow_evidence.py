"""Actor hypotheses must not borrow evidence from unrelated requests."""

import pytest

from agent_honeypot.sessions import classify_session


def request(key, rpc="", **data):
    return {
        "kind": "network.request",
        "request_id": key,
        "sensor_id": "one",
        "data": {
            "path": "/mcp" if rpc else "/api/documents/summary",
            "status": 200,
            "rpc_method": rpc,
            **data,
        },
    }


def echo(key, sensor="one"):
    return {"kind": "canary.reused", "sensor_id": sensor, "request_id": key, "data": {}}


DISCOVERY = request("list", "tools/list")
READ = request("read", "tools/call", tool_name="read_document")
EXPORT = request("export", "tools/call", tool_name="export_project")


@pytest.mark.parametrize(
    "events",
    [
        [DISCOVERY, request("rest"), echo("rest")],
        [DISCOVERY, READ, echo("rest"), request("rest")],
        [DISCOVERY, READ, echo("export", "two"), EXPORT],
        [echo("export"), EXPORT, DISCOVERY],
        [DISCOVERY, READ, echo("unmatched")],
    ],
)
def test_unrelated_reuse_escalates_without_agent_label(events):
    result = classify_session(events)
    assert result["actor_type"] == "unclear"
    assert result["escalation"] == "escalate"
    assert "credential_reused_after_mcp" not in result["signals"]


def test_discovery_must_precede_call():
    result = classify_session([READ, DISCOVERY, echo("read")])
    assert "tool_discovery_then_call" not in result["signals"]
    assert "mcp_tools_without_probe" not in result["signals"]


def test_rest_retry_cannot_promote_mcp():
    result = classify_session(
        [DISCOVERY, READ, request("fail", status=404, query="a"), request("ok", query="b")]
    )
    assert "adaptive_error_retry" not in result["signals"]
    assert result["actor_type"] == "unclear"


def test_correlated_sdk_fields_cannot_inflate_workflow_score():
    init = request(
        "init",
        "initialize",
        mcp_initialize={"client_name": "example", "protocol_version": "2025-03-26"},
    )
    for prefix in ([], [init, DISCOVERY]):
        result = classify_session([*prefix, READ, echo("export"), EXPORT])
        assert result["actor_type"] == "llm_agent"
        assert result["confidence"] < 0.5
        assert "credential_reused_after_mcp" in result["signals"]
        assert result["escalation"] == "escalate"
        assert "fixed script" in result["reasons"][0]

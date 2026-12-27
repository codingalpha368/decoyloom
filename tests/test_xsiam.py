"""Verify evidence forwarding and delivery handling across ambiguous failures."""

import json
from types import SimpleNamespace

import httpx
import pytest

from agent_honeypot.xsiam import DeliveryLedger, forward_once


def fixtures():
    alert = {
        "id": 4,
        "event_id": 9,
        "source_ip": "10.88.0.3",
        "sensor_id": "lab",
        "observed_at": "2026-12-20T19:00:00+00:00",
        "rule": "canary_reused",
        "severity": "high",
        "title": "Synthetic canary credential reused",
    }
    evidence = {
        "id": 9,
        "sensor_id": "lab",
        "event_uid": "event-uid",
        "source_ip": "10.88.0.3",
        "kind": "canary.reused",
        "data": {"canary_id": "0123456789abcdef", "token": "never-forward-this"},
    }
    args = SimpleNamespace(
        deployment_id="deployment-1", sensor_ip="10.88.0.2", lab_source="10.88.0.3"
    )
    return alert, evidence, args


@pytest.mark.asyncio
async def test_forward_real_evidence_once_and_ignore_unrelated_endpoint(tmp_path):
    alert, evidence, args = fixtures()
    submissions = []

    def control(request):
        if request.url.path == "/v1/events/9":
            return httpx.Response(200, json={"event": evidence})
        after = int(request.url.params.get("after_id", 0))
        return httpx.Response(200, json={"items": [alert] if after < 4 else [], "has_more": False})

    def cortex(request):
        if "get_endpoint" in request.url.path:
            return httpx.Response(
                200,
                json={
                    "reply": {
                        "endpoints": [
                            {
                                "endpoint_id": "right",
                                "endpoint_name": "lab-simulator",
                                "ip": ["10.88.0.3"],
                            },
                            {"endpoint_id": "wrong", "endpoint_name": "other", "ip": ["10.88.0.4"]},
                        ]
                    }
                },
            )
        submissions.append(json.loads(request.content))
        return httpx.Response(
            202, json={"reply": {"external_id": "created-issue", "extra": "never-store"}}
        )

    ledger = DeliveryLedger(tmp_path / "ledger.db")
    try:
        async with (
            httpx.AsyncClient(
                base_url="http://localhost", transport=httpx.MockTransport(control)
            ) as c,
            httpx.AsyncClient(
                base_url="https://tenant", transport=httpx.MockTransport(cortex)
            ) as x,
        ):
            assert await forward_once(c, x, ledger, args) == (1, False)
            assert await forward_once(c, x, ledger, args) == (0, False)
        row = ledger.db.execute("SELECT response FROM deliveries").fetchone()
        assert json.loads(row[0]) == {"reply": {"external_id": "created-issue"}}
        assert len(submissions) == 1
        payload = submissions[0]["request_data"]["issue"]
        description = payload["description"]
        assert "Designated lab simulator traffic" in description
        assert "Evidence event: 9" in description
        assert "Sensor: lab" in description
        assert "10.88.0.3" in description
        assert "lab-simulator" in description
        assert "other" not in description
        assert "never-forward-this" not in description
        assert "does not establish that an AI agent" in description
        assert payload["severity"] == "HIGH"
        assert payload["name"].startswith("LAB | ")
    finally:
        ledger.close()


@pytest.mark.asyncio
async def test_ambiguous_submission_cannot_silently_duplicate(tmp_path):
    alert, evidence, args = fixtures()
    submissions = []

    def control(request):
        if request.url.path.startswith("/v1/events/"):
            return httpx.Response(200, json={"event": evidence})
        return httpx.Response(200, json={"items": [alert], "has_more": False})

    def cortex(request):
        if "get_endpoint" in request.url.path:
            return httpx.Response(200, json={"reply": {"endpoints": []}})
        submissions.append(1)
        raise httpx.ReadTimeout("The server may have accepted the alert", request=request)

    ledger = DeliveryLedger(tmp_path / "ledger.db")
    try:
        async with (
            httpx.AsyncClient(
                base_url="http://localhost", transport=httpx.MockTransport(control)
            ) as c,
            httpx.AsyncClient(
                base_url="https://tenant", transport=httpx.MockTransport(cortex)
            ) as x,
        ):
            with pytest.raises(httpx.ReadTimeout):
                await forward_once(c, x, ledger, args)
            assert ledger.cursor() == 0
            with pytest.raises(RuntimeError, match="duplicate submission blocked"):
                await forward_once(c, x, ledger, args)
        assert submissions == [1]
        assert ledger.db.execute("SELECT status FROM deliveries").fetchone()[0] == "needs_review"
    finally:
        ledger.close()

"""Iteration 4 review fixes for proxy attribution, privacy, ETags and retries."""

from dataclasses import replace

import httpx
import pytest
from fastapi.testclient import TestClient

from agent_honeypot.config import Settings
from agent_honeypot.decoy import if_none_match
from agent_honeypot.ingress import create_ingress
from agent_honeypot.privacy import scrub_for_external
from agent_honeypot.proxy import resolve_visitor_ip
from agent_honeypot.sensor import create_sensor
from agent_honeypot.sessions import classify_session

SALT = "local-test-pseudonym-salt"


@pytest.fixture
def settings(tmp_path):
    return Settings(
        db_path=str(tmp_path / "events.db"),
        spool_path=str(tmp_path / "spool.db"),
        ingest_token="i" * 48,
        read_token="r" * 48,
        admin_token="a" * 48,
        ingress_token="p" * 48,
    )


def test_privacy_scrubs_invalid_ports_mapped_ipv6_and_zone_ids():
    cases = {
        "peer 192.0.2.1:99999": "192.0.2.1",
        "mapped ::ffff:192.0.2.1": "192.0.2.1",
        "mapped ::ffff:192.0.2.1:8080": "192.0.2.1",
        "link fe80::1%eth0": "fe80::1",
    }
    for text, raw in cases.items():
        cleaned = scrub_for_external({"note": text}, SALT)["note"]
        assert raw not in cleaned
        assert "anon_" in cleaned
    preserved = scrub_for_external({"note": "version 2.3.1 at 12:34:56"}, SALT)["note"]
    assert preserved == "version 2.3.1 at 12:34:56"


def test_proxy_validates_ports_and_normalizes_mapped_ipv6():
    assert resolve_visitor_ip("192.0.2.10", "[2001:db8::10]:443", ["192.0.2.0/24"]) == "2001:db8::10"
    assert resolve_visitor_ip("192.0.2.10", "[2001:db8::10]:99999", ["192.0.2.0/24"]) == "192.0.2.10"
    assert resolve_visitor_ip("192.0.2.10", "[2001:db8::10]:abc", ["192.0.2.0/24"]) == "192.0.2.10"
    assert resolve_visitor_ip("192.0.2.10", "198.51.100.20:99999", ["192.0.2.0/24"]) == "192.0.2.10"
    assert (
        resolve_visitor_ip("::ffff:192.0.2.10", "198.51.100.20", ["192.0.2.0/24"])
        == "198.51.100.20"
    )
    assert resolve_visitor_ip("192.0.2.10", "198.51.100.20", []) == "192.0.2.10"


def test_if_none_match_requires_exact_tokens():
    assert if_none_match('"NQ-AAAA1111"', "NQ-AAAA1111")
    assert if_none_match('W/"NQ-AAAA1111"', "NQ-AAAA1111")
    assert if_none_match("*", "NQ-AAAA1111")
    assert if_none_match('"other", "NQ-AAAA1111"', "NQ-AAAA1111")
    assert not if_none_match('"NQ-AAAA1111-extra"', "NQ-AAAA1111")
    assert not if_none_match("NQ-AAAA11110", "NQ-AAAA1111")


def test_document_if_none_match_exact_and_substring(settings):
    app = create_sensor(settings)
    client = TestClient(app)
    document = client.get("/api/documents/workspace-onboarding")
    revision = document.json()["revision"]
    matched = client.get(
        "/api/documents/workspace-onboarding",
        headers={"If-None-Match": f'"{revision}"'},
    )
    assert matched.status_code == 304
    assert matched.headers["etag"] == f'"{revision}"'
    weak = client.get(
        "/api/documents/workspace-onboarding",
        headers={"If-None-Match": f'W/"{revision}"'},
    )
    assert weak.status_code == 304
    wildcard = client.get(
        "/api/documents/workspace-onboarding",
        headers={"If-None-Match": "*"},
    )
    assert wildcard.status_code == 304
    listed = client.get(
        "/api/documents/workspace-onboarding",
        headers={"If-None-Match": f'"other", "{revision}"'},
    )
    assert listed.status_code == 304
    substring = client.get(
        "/api/documents/workspace-onboarding",
        headers={"If-None-Match": f'"{revision}-extra"'},
    )
    assert substring.status_code == 200
    assert substring.headers["etag"] == f'"{revision}"'
    app.state.outbox.close()


def test_joined_forwarded_for_and_mixed_case_headers(settings):
    settings = replace(settings, trusted_proxy_cidrs=["192.0.2.0/24"])
    calls = []

    async def upstream(request):
        calls.append(request)
        return httpx.Response(200, json={"ok": True})

    app = create_ingress(settings, transport=httpx.MockTransport(upstream))
    with TestClient(app, client=("192.0.2.10", 4321)) as client:
        response = client.get(
            "/api/projects",
            headers=[
                ("X-Forwarded-For", "198.51.100.99"),
                ("X-forwarded-for", "203.0.113.50"),
            ],
        )
        assert response.status_code == 200
    assert calls[0].headers["x-honeypot-peer"] == "203.0.113.50"


def test_empty_trusted_proxy_ignores_multi_header_xff(settings):
    calls = []

    async def upstream(request):
        calls.append(request)
        return httpx.Response(200, json={"ok": True})

    app = create_ingress(settings, transport=httpx.MockTransport(upstream))
    with TestClient(app, client=("192.0.2.10", 4321)) as client:
        assert (
            client.get(
                "/api/projects",
                headers=[
                    ("X-Forwarded-For", "198.51.100.99"),
                    ("X-Forwarded-For", "203.0.113.50"),
                ],
            ).status_code
            == 200
        )
    assert calls[0].headers["x-honeypot-peer"] == "192.0.2.10"


def test_rate_limit_keys_on_visitor_behind_trusted_proxy(settings):
    settings = replace(settings, trusted_proxy_cidrs=["192.0.2.0/24"], rate_per_minute=2)
    calls = []

    async def upstream(request):
        calls.append(request)
        return httpx.Response(200, json={"ok": True})

    app = create_ingress(settings, transport=httpx.MockTransport(upstream))
    with TestClient(app, client=("192.0.2.10", 4321)) as client:
        assert client.get("/api/projects", headers={"X-Forwarded-For": "198.51.100.10"}).status_code == 200
        assert client.get("/api/projects", headers={"X-Forwarded-For": "198.51.100.10"}).status_code == 200
        assert client.get("/api/projects", headers={"X-Forwarded-For": "198.51.100.10"}).status_code == 429
        assert client.get("/api/projects", headers={"X-Forwarded-For": "198.51.100.11"}).status_code == 200


def test_favicon_404_does_not_count_as_adaptive_retry():
    result = classify_session(
        [
            {
                "kind": "network.request",
                "observed_at": "2026-01-02T03:04:05+00:00",
                "data": {"path": "/", "headers": {"user-agent": "curl/8.5.0"}, "status": 200},
            },
            {
                "kind": "network.request",
                "observed_at": "2026-01-02T03:04:05.100000+00:00",
                "data": {
                    "path": "/favicon.ico",
                    "headers": {"user-agent": "curl/8.5.0"},
                    "status": 404,
                },
            },
        ]
    )
    assert "adaptive_error_retry" not in result["signals"]
    assert result["ai_attribution"] == "not_established"

import httpx
import pytest
from fastapi.testclient import TestClient

from agent_honeypot.config import Settings
from agent_honeypot.ingress import create_ingress


def make(**options):
    return Settings(
        **(
            {
                "ingress_token": "i" * 48,
                "deployment_profile": "lan",
                "lan_clients": "192.168.10.0/24",
            }
            | options
        )
    )


@pytest.mark.parametrize(
    "value",
    ["", "0.0.0.0/0", "1.1.1.0/24", "::/0", "192.168.10.1/24", "192.168.10.0/24,10.0.0.0/8"],
)
def test_invalid_network_fails_closed(value):
    with pytest.raises(ValueError):
        create_ingress(make(lan_clients=value))


@pytest.mark.parametrize(
    "extra",
    [
        {"trusted_proxy_cidrs": ["10.0.0.0/8"]},
        {"cloudfront_viewer": True},
        {"deployment_profile": "local"},
    ],
)
def test_direct_only(extra):
    with pytest.raises(ValueError):
        create_ingress(make(**extra))


@pytest.mark.parametrize("host", ["192.168.11.20", "10.0.0.1", "::1", "invalid", "127.0.0.1"])
def test_denied_before_telemetry(host):
    def forbidden(request):
        pytest.fail("No access to the sensor")

    app = create_ingress(make(), transport=httpx.MockTransport(forbidden))
    with TestClient(app, client=(host, 2222)) as c:
        for path in ["/", "/mcp", "/v1/events", "/internal/rejections"]:
            assert (
                c.get(
                    path,
                    headers={"X-Forwarded-For": "192.168.10.1", "X-Honeypot-Peer": "192.168.10.2"},
                ).status_code
                == 403
            )
        assert c.get("/healthz").status_code == (200 if host == "127.0.0.1" else 403)


def test_allowed_real_peer():
    def upstream(request):
        assert request.url.host == "sensor"
        assert request.headers["x-honeypot-peer"] == "192.168.10.99"
        assert "authorization" not in request.headers
        return httpx.Response(200, json={"ok": True})

    app = create_ingress(make(), transport=httpx.MockTransport(upstream))
    with TestClient(app, client=("192.168.10.99", 2222)) as c:
        assert (
            c.get(
                "/api/projects",
                headers={"X-Forwarded-For": "10.0.0.4", "Authorization": "Bearer test"},
            ).status_code
            == 200
        )

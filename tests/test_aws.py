import json
import os
import runpy
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
network_settings = runpy.run_path(str(ROOT / "deploy/aws/install.py"))["network_settings"]


def test_bind_boundary():
    nets = ["10.1.1.0/24", "10.1.2.0/24"]
    assert network_settings("127.0.0.1", []) == ("127.0.0.1", "")
    assert network_settings("10.1.3.8", nets) == ("10.1.3.8", ",".join(nets))
    for target, blocks in [
        ("0.0.0.0", nets),
        ("10.1.1.1", nets),
        ("10.1.3.8", nets * 2),
        ("10.1.3.8", ["0.0.0.0/0", nets[0]]),
        ("10.1.3.8", []),
    ]:
        with pytest.raises(ValueError):
            network_settings(target, blocks)


@pytest.mark.skipif(not shutil.which("docker"), reason="Docker CLI missing")
def test_aws_runtime_boundaries():
    config = json.loads(
        subprocess.check_output(
            [
                "docker",
                "compose",
                "--env-file",
                "/dev/null",
                "-f",
                "compose.yaml",
                "-f",
                "compose.aws.yaml",
                "config",
                "--format",
                "json",
            ],
            cwd=ROOT,
            env={
                "PATH": os.environ["PATH"],
                "SENSOR_BIND": "0.0.0.0",
                "RELEASE_IMAGE": "test:1",
                "JEV_ENABLED": "true",
                "DECOY_HOST": "lab.example",
                "CLOUD_SENSOR_ID": "east",
            },
        )
    )
    services = config["services"]
    ingress, control, sensor = [services[k] for k in ("ingress", "control", "sensor")]
    assert not set(ingress["networks"]) & set(control["networks"])
    assert all(config["networks"][n]["internal"] for n in sensor["networks"])
    assert not sensor.get("ports")
    assert sensor["environment"]["DECOY_MCP"] == "true"
    assert control["environment"]["JEV_ENABLED"] == "false"
    assert not any(s.get("build") for s in services.values())
    assert all(s["read_only"] and s["cap_drop"] == ["ALL"] for s in services.values())
    for service in (control, ingress):
        (port,) = service["ports"]
        assert port["host_ip"] == "127.0.0.1"


def test_viewer_identity_requires_one_claim_and_trusted_alb():
    import httpx
    from fastapi.testclient import TestClient

    from agent_honeypot.config import Settings
    from agent_honeypot.ingress import create_ingress

    def upstream(request):
        assert "x-nq-viewer" not in request.headers
        return httpx.Response(200, text=request.headers["x-honeypot-peer"])

    settings = Settings(
        cloudfront_viewer=True, trusted_proxy_cidrs=["10.1.1.0/24"], ingress_token="x" * 40
    )
    for peer in ("10.1.1.3", "192.0.2.34"):
        app = create_ingress(settings, httpx.MockTransport(upstream))
        with TestClient(app, client=(peer, 54321)) as client:
            fake = ("x-forwarded-for", "203.0.113.5")
            real = ("x-nq-viewer", "198.51.100.9")
            expected = real[1] if peer.startswith("10.") else peer
            assert client.get("/", headers=[fake, real]).text == expected
            for claims in ([], [real, real], [("x-nq-viewer", "invalid")]):
                assert client.get("/", headers=[fake, *claims]).text == peer


@pytest.mark.skipif(
    not shutil.which("node"), reason="Node is required for the CloudFront runtime fixture"
)
def test_aws_viewer_gate():
    import textwrap

    template = (ROOT / "deploy/aws/stack.yaml").read_text()
    function = textwrap.dedent(
        template.split("FunctionCode: !Sub |\n", 1)[1].split("  Distribution:", 1)[0]
    )
    for mode in ("closed", "test", "public"):
        code = function.replace("${Exposure}", mode).replace("${TestSource}", "192.0.2.8/32")
        for ip in ("192.0.2.8", "198.51.100.5"):
            request = {
                "headers": {
                    "x-nq-viewer": {"value": "spoof"},
                    "authorization": {"value": "private"},
                },
                "cookies": {"session": {"value": "private"}},
            }
            event = {"viewer": {"ip": ip}, "request": request}
            script = code + "\nconsole.log(JSON.stringify(handler(" + json.dumps(event) + ")));"
            result = json.loads(subprocess.check_output(["node", "-e", script]))
            if mode == "public" or (mode == "test" and ip == "192.0.2.8"):
                assert result == {"headers": {"x-nq-viewer": {"value": ip}}, "cookies": {}}
            else:
                assert result["statusCode"] == 403

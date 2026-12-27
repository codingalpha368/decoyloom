"""Cloud VM acceptance checks. Compose renders configuration without starting services."""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from agent_honeypot.config import Settings

ROOT = Path(__file__).resolve().parents[1]


def render(sensor_id):
    if not shutil.which("docker"):
        pytest.skip("Compose rendering requires Docker CLI")
    return subprocess.run(
        [
            "docker",
            "compose",
            "--env-file",
            "/dev/null",
            "-f",
            "compose.yaml",
            "-f",
            "compose.cloud.yaml",
            "config",
            "--format",
            "json",
        ],
        check=False,
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=15,
        env={
            **os.environ,
            "CLOUD_SENSOR_ID": sensor_id,
            "SENSOR_BIND": "0.0.0.0",
            "JEV_ENABLED": "true",
            "TRUSTED_PROXY_CIDRS": "0.0.0.0/0",
        },
    )


def test_cloud_private_defaults():
    result = render("private-east-01")
    assert result.returncode == 0, result.stderr
    config = json.loads(result.stdout)
    services = config["services"]
    for name, port in (("ingress", 8080), ("control", 8081)):
        (binding,) = services[name]["ports"]
        assert binding["host_ip"] == "127.0.0.1"
        assert binding["target"] == int(binding["published"]) == port
    assert not services["ingress"]["environment"]["TRUSTED_PROXY_CIDRS"]
    control = services["control"]
    assert control["environment"]["JEV_ENABLED"] == "false"
    assert "typesafe_api_key" not in {s["source"] for s in control["secrets"]}
    sensor = services["sensor"]
    assert not sensor.get("ports")
    assert set(sensor["networks"]) == {"trap"}
    assert config["networks"]["trap"]["internal"]
    assert sensor["environment"]["SENSOR_ID"] == "private-east-01"
    assert {s["source"] for s in sensor["secrets"]} == {"ingest_token", "ingress_token"}
    assert all(s["environment"]["DEPLOYMENT_PROFILE"] == "lan" for s in services.values())


def test_cloud_requires_explicit_id():
    result = render("")
    assert result.returncode and "CLOUD_SENSOR_ID" in result.stderr


@pytest.mark.parametrize("value", ["  ", "x" * 81])
def test_invalid_sensor_id_fails_before_events_are_queued(value):
    with pytest.raises(ValueError, match="SENSOR_ID"):
        Settings(sensor_id=value, ingest_token="i" * 48).require("ingest_token")

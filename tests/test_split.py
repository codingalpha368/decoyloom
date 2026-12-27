"""Role separation and fail-closed deployment settings."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def prepare(path, receiver):
    return subprocess.run(
        [
            sys.executable,
            str(ROOT / "deploy/split/prepare.py"),
            "--out",
            str(path),
            "--receiver",
            receiver,
            "--public-ip",
            "192.0.2.44",
            "--id",
            "sensor-test",
            "--image",
            "agent-honeypot:" + "b" * 40,
        ],
        capture_output=True,
        check=False,
    )


def test_refuse_public_receiver(tmp_path):
    target = tmp_path / "pair"
    assert prepare(target, "203.0.113.1").returncode
    assert not target.exists()


@pytest.mark.skipif(
    os.getuid() == 0 or not shutil.which("openssl"), reason="Requires non-root OpenSSL"
)
def test_role_bundles(tmp_path):
    target = tmp_path / "pair"
    result = prepare(target, "10.77.0.2")
    assert result.returncode == 0, result.stderr
    assert prepare(target, "10.77.0.2").returncode
    sensor = target / "sensor" / "secrets"
    control = target / "control" / "secrets"
    assert {p.name for p in sensor.iterdir()} == {"ingress_token", "ingest_token", "link"}
    assert {p.name for p in control.iterdir()} == {
        "read_token",
        "admin_token",
        "ingest_token",
        "link",
        "pseudonym_salt",
    }
    for file in ("ingest_token", "link/ca.crt"):
        assert (sensor / file).read_bytes() == (control / file).read_bytes()
    assert (sensor / "link/peer.key").read_bytes() != (control / "link/peer.key").read_bytes()
    assert not list(target.rglob("ca.key"))
    for folder in (control, sensor):
        assert all(not (p.stat().st_mode & 0o077) for p in folder.rglob("*"))
    if not shutil.which("docker"):
        return
    for role, expected in (
        ("sensor", {"sender", "sensor", "ingress"}),
        ("control", {"receiver", "control"}),
    ):
        config = json.loads(
            subprocess.check_output(
                ["docker", "compose", "config", "--format", "json"],
                cwd=target / role,
                env={"PATH": os.environ["PATH"], "SENSOR_BIND": "0.0.0.0", "JEV_ENABLED": "true"},
            )
        )
        services = config["services"]
        assert set(services) == expected
        assert all(s["read_only"] and s["cap_drop"] == ["ALL"] for s in services.values())
        if role == "control":
            assert services["control"]["ports"][0]["host_ip"] == "127.0.0.1"
            assert services["receiver"]["ports"][0]["host_ip"] == "10.77.0.2"
            assert services["control"]["environment"]["JEV_ENABLED"] == "false"
        else:
            assert services["ingress"]["ports"][0]["host_ip"] == "127.0.0.1"
            assert all(config["networks"][n]["internal"] for n in services["sensor"]["networks"])
            assert not set(services["sender"]["networks"]) & set(services["ingress"]["networks"])

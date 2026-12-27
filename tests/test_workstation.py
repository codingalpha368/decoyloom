"""Fresh workstation initialization with a disposable home and no running services."""

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_prepare_private_home(tmp_path):
    docker = tmp_path / "docker"
    docker.write_text('#!/bin/sh\ntest "$1" = build\n')
    docker.chmod(0o700)
    env = dict(os.environ, HOME=str(tmp_path), PATH=str(tmp_path) + os.pathsep + os.environ["PATH"])
    cmd = [sys.executable, "-I", str(ROOT / "scripts/workstation.py"), "prepare"]
    subprocess.run(cmd, env=env, check=True)
    home = tmp_path / ".local/share/decoyloom/workstation"
    assert home.stat().st_mode & 0o077 == 0
    key = (home / "secrets/read_token").read_text()
    assert len(key) > 31 and not (home / "secrets/typesafe_api_key").read_text()
    assert "JEV_ENABLED=false" in (home / ".env").read_text()
    mcp = (home / "owner-mcp.json").read_text()
    assert key.strip() not in mcp
    assert json.loads(mcp)["mcpServers"]["decoyloom-control"]["env"]["READ_TOKEN_FILE"] == str(
        home / "secrets/read_token"
    )
    assert "127.0.0.1:8081:8081" in (home / "compose.override.yaml").read_text()
    assert subprocess.run(cmd, env=env, check=False).returncode != 0
    assert (home / "secrets/read_token").read_text() == key


def test_workstation_directory_precedence(tmp_path, monkeypatch):
    from decoyloom.paths import workstation_home

    monkeypatch.setenv("HOME", str(tmp_path))
    base = tmp_path / ".local/share"
    legacy = base / "north-quay"
    current = base / "decoyloom/workstation"
    assert workstation_home() == current
    legacy.mkdir(parents=True)
    assert workstation_home() == legacy
    current.mkdir(parents=True)
    assert workstation_home() == current


def test_vlan_shares_workspace_identity(tmp_path):
    import shutil

    import pytest

    if not shutil.which("docker"):
        pytest.skip("Compose CLI required")
    base = tmp_path / ".env"
    base.write_text("DECOY_ORG_NAME=Cedar Bay\nDECOY_PERSONA=marlow-freight\n")
    vlan = tmp_path / ".vlan.env"
    vlan.write_text(
        "LAN_IMAGE=fixture\nLAN_ADDRESS=192.168.50.20\nLAN_CLIENTS=192.168.50.0/24\nTRAP_NETWORK=isolated\n"
    )
    rendered = subprocess.check_output(
        [
            "docker",
            "compose",
            "--env-file",
            base,
            "--env-file",
            vlan,
            "-f",
            ROOT / "compose.vlan.yaml",
            "config",
            "--format",
            "json",
        ],
        env={"PATH": os.environ["PATH"], "HOME": str(tmp_path)},
    )
    service = json.loads(rendered)["services"]["decoy"]
    assert service["environment"]["DECOY_ORG_NAME"] == "Cedar Bay"
    assert service["environment"]["DECOY_PERSONA"] == "marlow-freight"
    assert service["ports"][0]["host_ip"] == "192.168.50.20"

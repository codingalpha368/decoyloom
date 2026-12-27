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
    home = tmp_path / ".local/share/north-quay"
    assert home.stat().st_mode & 0o077 == 0
    key = (home / "secrets/read_token").read_text()
    assert len(key) > 31 and not (home / "secrets/typesafe_api_key").read_text()
    assert "JEV_ENABLED=false" in (home / ".env").read_text()
    mcp = (home / "owner-mcp.json").read_text()
    assert key.strip() not in mcp
    assert json.loads(mcp)["mcpServers"]["agent-honeypot-control"]["env"]["READ_TOKEN_FILE"] == str(
        home / "secrets/read_token"
    )
    assert "127.0.0.1:8081:8081" in (home / "compose.override.yaml").read_text()
    assert subprocess.run(cmd, env=env, check=False).returncode != 0
    assert (home / "secrets/read_token").read_text() == key

import json
from pathlib import Path

import pytest
from test_local_console import script

from agent_honeypot import collectors

wizard = script("install")


def interview(monkeypatch, answers, tokens=()):
    prompts = iter(answers)
    keys = iter(tokens)
    monkeypatch.setattr("builtins.input", lambda label: next(prompts))
    monkeypatch.setattr(wizard.getpass, "getpass", lambda prompt: next(keys))
    return wizard.interview()


def test_defaults_and_reconfigure(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    settings = interview(monkeypatch, [""] * 6)
    env, files, options = settings
    assert env["SENSOR_BIND"] == "127.0.0.1" and env["JEV_ENABLED"] == "false"
    assert env["INVESTIGATOR_PROVIDER"] == env["ARCHITECT_MODE"] == "local"
    assert files == {"typesafe_api_key": ""} and options["receiver"] == "none"
    wizard.configure(*settings)
    folder = wizard.ROOT / "secrets"
    keys = [(folder / k).read_text() for k in wizard.INTERNAL]
    assert len(set(keys)) == len(keys)
    evidence = wizard.ROOT / "data/control/events.db"
    evidence.write_text("synthetic")
    wizard.configure(*settings)
    assert keys == [(folder / k).read_text() for k in wizard.INTERNAL]
    assert evidence.read_text() == "synthetic"


@pytest.mark.parametrize("provider", ["3", "4"])
def test_keys_and_private_overlay(tmp_path, monkeypatch, capsys, provider):
    monkeypatch.chdir(tmp_path)
    tokens = ["provider-fixture", "jev-fixture", "receiver-fixture"]
    settings = interview(
        monkeypatch,
        [
            "",
            "",
            provider,
            "fixture-model",
            "3",
            "3",
            "y",
            "3",
            "https://logs.example.org/events",
            "y",
        ],
        tokens,
    )
    wizard.configure(*settings)
    root = wizard.ROOT
    assert "ARCHITECT_MODE=advisor" in (root / ".env").read_text()
    output = (
        capsys.readouterr().out + (root / ".env").read_text() + (root / "settings.json").read_text()
    )
    assert all(t not in output for t in tokens)
    assert all(p.stat().st_mode & 0o077 == 0 for p in (root / "secrets").rglob("*") if p.is_file())
    assert collectors.settings(root, "https")[2] == {"Authorization": "Bearer receiver-fixture"}
    monkeypatch.setattr(wizard, "yes", lambda _: False)
    monkeypatch.setattr(wizard.os, "execvp", lambda *_: pytest.fail("unexpected send"))
    wizard.forward(settings[2])


@pytest.mark.parametrize(
    "url",
    ["http://example.org", "https://example.org/?token=x", "https://u@host", "https://host:0"],
)
def test_invalid_receiver(monkeypatch, url):
    monkeypatch.setattr("builtins.input", lambda _: url)
    with pytest.raises(ValueError):
        wizard.receiver("https", {})


def test_pinned_syslog(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    settings = interview(
        monkeypatch, ["", "", "", "", "", "4", "syslog+tls://logs.example.org:6514", ""]
    )
    wizard.configure(*settings)
    assert collectors.settings(wizard.ROOT, "syslog")[0].endswith(":6514")
    with pytest.raises(ValueError, match="pinned"):
        wizard.configure(
            *interview(monkeypatch, ["", "", "", "", "", "4", "syslog+tls://other.example.org", ""])
        )


def test_xsiam_prompt_and_forward(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    settings = interview(
        monkeypatch,
        [
            "",
            "",
            "",
            "",
            "",
            "2",
            "https://api-test.xdr.us.paloaltonetworks.com/logs/v1/event",
            "y",
        ],
        ["fixture-key"],
    )
    wizard.configure(*settings)
    calls = []
    monkeypatch.setattr(wizard.os, "execvp", lambda cmd, args: calls.append(args))
    monkeypatch.setattr(wizard.os, "environ", {})
    monkeypatch.setattr(wizard, "yes", lambda _: True)
    wizard.forward(settings[2])
    assert "--events-after" in calls[0] and "--follow" in calls[0]
    assert "--receiver" not in calls[0] and "fixture-key" not in calls[0]


def test_refuse_public_mapping(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    Path("compose.yaml").write_text("services: {}")
    wizard.configure(*interview(monkeypatch, [""] * 6))
    services = {
        "control": {"ports": [{"host_ip": "0.0.0.0", "published": 8081}]},
        "ingress": {"ports": [{"host_ip": "127.0.0.1", "published": 8080}]},
    }
    monkeypatch.setattr(wizard, "docker", lambda *a, **kw: json.dumps({"services": services}))
    with pytest.raises(ValueError, match="ports"):
        wizard.compose()


def test_startup_retry_is_bounded(monkeypatch):
    calls = []

    def failed(*args):
        calls.append(args)
        raise wizard.subprocess.CalledProcessError(1, "docker")

    monkeypatch.setattr(wizard, "docker", failed)
    monkeypatch.setattr(wizard, "diagnose", lambda args: True)
    monkeypatch.setattr(wizard.time, "sleep", lambda n: None)
    with pytest.raises(wizard.subprocess.CalledProcessError):
        wizard.start(["compose"], True)
    assert len(calls) == 2
    assert "--force-recreate" in calls[0] and "--force-recreate" not in calls[1]


def test_doctor_avoids_raw_logs(monkeypatch, tmp_path, capsys):
    monkeypatch.chdir(tmp_path)
    wizard.configure(*interview(monkeypatch, [""] * 6))
    row = {
        "Service": "sensor",
        "Health": "unhealthy",
        "State": "running",
        "Command": "private-value",
    }
    monkeypatch.setattr(wizard, "docker", lambda *args, **kw: json.dumps(row))
    assert wizard.diagnose(["compose"])
    assert "private-value" not in capsys.readouterr().out
    (wizard.ROOT / "secrets/ingest_token").unlink()
    assert not wizard.diagnose(["compose"])


def test_workspace_name_saved_and_preserved(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    settings = interview(monkeypatch, ["2", "${HOME}", "Cedar Bay", "", "", "", ""])
    wizard.configure(*settings)
    env, _, _ = interview(monkeypatch, [""] * 6)
    assert env["DECOY_PERSONA"] == "helios-grid"
    assert env["DECOY_ORG_NAME"] == "Cedar Bay"
    env, _, _ = interview(monkeypatch, ["2", "", "", "", "", ""])
    assert env["DECOY_ORG_NAME"] == "North Quay"

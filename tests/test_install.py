import json
from pathlib import Path

import pytest
from test_local_console import script

from decoyloom import collectors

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


@pytest.mark.parametrize("running", [True, False])
def test_upgrade_rolls_back_service_files_and_image(tmp_path, monkeypatch, running):
    monkeypatch.chdir(tmp_path)
    wizard.write(wizard.ROOT / "compose.yaml", "installed")
    calls = []

    def docker(*args, **kwargs):
        calls.append(args)
        if "inspect" in args:
            return "sha256:" + "a" * 64
        if "ps" in args:
            return "control\nsensor\ningress\n" if running else ""

    def compose(refresh=True):
        if refresh:
            wizard.write(wizard.ROOT / "compose.yaml", "candidate")
        return ["compose"]

    def start(args, force):
        if not force:
            raise OSError("failed health check")
        calls.append(("restart",))

    monkeypatch.setattr(wizard, "compose", compose)
    monkeypatch.setattr(wizard, "docker", docker)
    monkeypatch.setattr(wizard, "start", start)
    with pytest.raises(wizard.SetupError, match="Previous release restored"):
        wizard.upgrade()
    assert (wizard.ROOT / "compose.yaml").read_text() == "installed"
    assert calls[-2][:2] == ("image", "tag") and calls[-2][-1] == wizard.IMAGE
    assert calls[-1] == (("restart",) if running else ("compose", "stop"))


def test_upgrade_success_keeps_installed_compose_on_status(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    wizard.write(wizard.ROOT / "compose.yaml", "old")
    wizard.write(wizard.ROOT / ".env", "INVESTIGATOR_PROVIDER=local")
    Path("compose.yaml").write_text("new")
    calls = []

    def docker(*args, **kwargs):
        calls.append(args)
        if "inspect" in args:
            return "sha256:" + "b" * 64
        if "ps" in args:
            return ""
        if "config" in args:
            return json.dumps(
                {
                    "services": {
                        key: {"ports": [{"host_ip": "127.0.0.1", "published": port}]}
                        for key, port in (("control", 8081), ("ingress", 8080))
                    }
                }
            )

    monkeypatch.setattr(wizard, "docker", docker)
    wizard.compose(refresh=False)
    assert (wizard.ROOT / "compose.yaml").read_text() == "old"
    wizard.upgrade()
    assert (wizard.ROOT / "compose.yaml").read_text() == "new"
    assert "up" in calls[-2] and calls[-1][:2] == ("image", "rm")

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
    monkeypatch.setattr(wizard, "diagnose", lambda args, strict, **kw: strict)
    wizard.compose(refresh=False)
    assert (wizard.ROOT / "compose.yaml").read_text() == "old"
    wizard.upgrade()
    assert (wizard.ROOT / "compose.yaml").read_text() == "new"
    assert any("up" in c for c in calls) and calls[-1][:2] == ("image", "rm")


def test_doctor_fails_closed_for_stopped_and_hung_services(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    wizard.configure(*interview(monkeypatch, [""] * 6))
    states = {
        name: {"State": "running", "Health": "healthy"} for name in ("control", "ingress", "sensor")
    }
    monkeypatch.setattr(wizard, "service_states", lambda args: states)
    monkeypatch.setattr(wizard, "probe", lambda args, role: role != "ingress")
    assert not wizard.diagnose([], strict=True)
    monkeypatch.setattr(wizard, "probe", lambda args, role: True)
    states["sensor"]["State"] = "exited"
    assert not wizard.diagnose([], strict=True)
    states["sensor"]["State"] = "running"
    monkeypatch.setattr(wizard, "docker", lambda *args, **kw: "wrong-sensor")
    assert not wizard.diagnose([], strict=True)
    monkeypatch.setattr(wizard, "docker", lambda *args, **kw: "sensor-1")
    monkeypatch.setattr(wizard, "database_checks", lambda **kw: [])
    assert wizard.diagnose([], strict=True)


@pytest.mark.parametrize("value", ["other", "x" * 81])
def test_config_drift_and_explicit_repair(tmp_path, monkeypatch, value):
    monkeypatch.chdir(tmp_path)
    wizard.configure(*interview(monkeypatch, [""] * 6))
    monkeypatch.setattr(wizard, "image_id", lambda: "sha256:" + "a" * 64)
    wizard.remember()
    env = wizard.ROOT / ".env"
    original = env.read_bytes()
    env.write_bytes(original + b"SENSOR_ID=" + value.encode() + b"\n")
    with pytest.raises(wizard.SetupError, match="drift"):
        wizard.check_drift()
    monkeypatch.setattr(wizard, "yes", lambda _: False)
    wizard.repair()
    assert env.read_bytes() != original
    calls = []
    monkeypatch.setattr(wizard, "yes", lambda _: True)
    monkeypatch.setattr(wizard, "compose", lambda refresh: [])
    monkeypatch.setattr(wizard, "start", lambda args, force: calls.append(force))
    monkeypatch.setattr(wizard, "diagnose", lambda args, strict, **kw: strict)
    wizard.repair()
    assert calls == [True] and env.read_bytes() == original
    wizard.check_drift()


def test_reconfigure_rollback(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    old = interview(monkeypatch, [""] * 6)
    wizard.configure(*old)
    monkeypatch.setattr(wizard, "image_id", lambda: "sha256:" + "a" * 64)
    wizard.remember()
    files = [wizard.ROOT / name for name in (".env", "settings.json", "secrets/typesafe_api_key")]
    before = [p.read_bytes() for p in files]
    monkeypatch.setattr(wizard, "compose", lambda refresh=True: [])
    monkeypatch.setattr(wizard, "docker", lambda *a, **kw: "ingress sensor control")
    calls = []
    monkeypatch.setattr(wizard, "start", lambda args, force: calls.append(force))
    monkeypatch.setattr(wizard, "diagnose", lambda args, strict, **kw: False)
    with pytest.raises(wizard.SetupError, match="restored"):
        wizard.reconfigure(
            {"DECOY_ORG_NAME": "Other"}, {"typesafe_api_key": "fixture"}, {"receiver": "none"}
        )
    assert calls == [True, True] and [p.read_bytes() for p in files] == before
    wizard.check_drift()


def test_doctor_cef_exit_status_and_redaction(monkeypatch, capsys):
    monkeypatch.setattr(wizard.sys, "argv", ["install", "doctor", "--cef"])

    def failed(cmd):
        assert cmd == "doctor"
        print("diagnostic detail")
        raise SystemExit(1)

    monkeypatch.setattr(wizard, "dispatch", failed)
    with pytest.raises(SystemExit) as exc:
        wizard.main()
    assert exc.value.code == 1
    assert (
        capsys.readouterr().out
        == "CEF:0|Decoyloom|Host|1|system.health_check_failed|health_check_failed|8|\n"
    )
    monkeypatch.setattr(wizard, "dispatch", lambda cmd: None)
    wizard.main()
    assert "system.healthy" in capsys.readouterr().out


def test_repair_never_replaces_bad_credentials(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    wizard.configure(*interview(monkeypatch, [""] * 6))
    file = wizard.ROOT / "secrets/read_token"
    file.chmod(0o640)
    with pytest.raises(wizard.SetupError, match="Unsafe"):
        wizard.repair()
    file.unlink()
    with pytest.raises(wizard.SetupError, match="Missing"):
        wizard.repair()
    assert not file.exists()


def test_database_health_checks(tmp_path, monkeypatch):
    from datetime import UTC, datetime

    from decoyloom.config import Settings
    from decoyloom.outbox import Outbox
    from decoyloom.store import Store

    monkeypatch.chdir(tmp_path)
    wizard.configure(*interview(monkeypatch, [""] * 6))
    settings = Settings(
        db_path="installation/data/control/events.db",
        spool_path="installation/data/sensor/spool.db",
    )
    store = Store(settings)
    box = Outbox(settings)
    try:
        assert "heartbeat" in " ".join(wizard.database_checks())
        with store.db:
            store.db.execute(
                "INSERT INTO sensor_delivery VALUES(?,?,0,0,0,1,0)",
                ("sensor-1", datetime.now(UTC).isoformat()),
            )
        assert wizard.database_checks() == []
        with box.db:
            box.db.execute("INSERT INTO pending(payload) VALUES ('{}')")
        assert "backlog" in " ".join(wizard.database_checks())
        assert not wizard.database_checks(activating=True)
        with store.db:
            store.db.execute("UPDATE sensor_delivery SET received_at='2000-01-01T00:00:00Z'")
        assert "heartbeat" in " ".join(wizard.database_checks(activating=True))
    finally:
        store.close()
        box.close()


def test_sensor_identity_change_requires_confirmation(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    wizard.configure(*interview(monkeypatch, [""] * 6))
    before = (wizard.ROOT / ".env").read_bytes()
    monkeypatch.setattr(wizard.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(wizard, "yes", lambda _: False)
    monkeypatch.setattr(wizard, "docker", lambda *a, **kw: "unix:///var/run/docker.sock")
    if wizard.os.getuid() == 0 or wizard.os.getgid() == 0:
        pytest.skip("The installer requires a non-root account")
    wizard.ROOT.chmod(0o700)
    wizard.dispatch("configure", "different")
    assert (wizard.ROOT / ".env").read_bytes() == before


def test_guardian_limits_and_drift(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    wizard.configure(*interview(monkeypatch, [""] * 6))
    monkeypatch.setattr(wizard, "image_id", lambda: "sha256:" + "a" * 64)
    wizard.remember()
    calls = []
    monkeypatch.setattr(wizard, "compose", lambda refresh: ["compose"])
    monkeypatch.setattr(wizard, "docker", lambda *args, **kw: calls.append(args))
    states = {
        name: {"State": "running", "Health": "healthy"} for name in ("control", "sensor", "ingress")
    }
    monkeypatch.setattr(wizard, "service_states", lambda args: states)
    monkeypatch.setattr(wizard, "diagnose", lambda args, **kw: bool(kw["since"]))
    wizard.guardian()
    assert not calls
    states["sensor"]["State"] = "paused"
    wizard.guardian()
    assert not calls
    states["sensor"]["State"] = "exited"
    for _ in range(3):
        wizard.guardian()
    assert len(calls) == 3 and all("--no-recreate" in c and "never" in c for c in calls)
    with pytest.raises(wizard.SetupError, match="budget"):
        wizard.guardian()
    monkeypatch.setattr(wizard, "image_id", lambda: "sha256:" + "b" * 64)
    with pytest.raises(wizard.SetupError, match="mismatch"):
        wizard.guardian()
    monkeypatch.setattr(wizard, "image_id", lambda: "sha256:" + "a" * 64)
    (wizard.ROOT / "compose.yaml").write_text("changed")
    with pytest.raises(wizard.SetupError, match="mismatch"):
        wizard.guardian()
    assert len(calls) == 3


def test_guardian_maintenance_precedes_docker(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    wizard.configure(*interview(monkeypatch, [""] * 6))
    monkeypatch.setattr(wizard, "docker", lambda *a, **kw: pytest.fail("Docker called"))
    wizard.dispatch("maintenance")
    wizard.dispatch("guardian")


def test_activation_rejects_prior_heartbeat_and_full_queue(tmp_path, monkeypatch):
    import sqlite3
    from datetime import UTC, datetime, timedelta

    monkeypatch.chdir(tmp_path)
    wizard.configure(*interview(monkeypatch, [""] * 6))
    now = datetime.now(UTC)
    with sqlite3.connect(wizard.ROOT / "data/control/events.db") as db:
        db.execute("CREATE TABLE sensor_delivery(sensor_id, failed, received_at, pending)")
        db.execute("INSERT INTO sensor_delivery VALUES('sensor-1',0,?,0)", (now.isoformat(),))
        db.commit()
        ticks = iter(range(0, 1000, 60))
        monkeypatch.setattr(wizard.time, "monotonic", lambda: next(ticks))

        def stale(since):
            return "heartbeat" in " ".join(
                wizard.database_checks(activating=True, since=since.isoformat())
            )

        assert stale(now + timedelta(seconds=1))
        assert not stale(now - timedelta(seconds=1))
        db.execute("UPDATE sensor_delivery SET pending=10000")
        db.commit()
        assert stale(now - timedelta(seconds=1))

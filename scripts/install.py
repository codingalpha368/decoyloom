"""Private, loopback-only Compose installer. Requires no Python packages."""

import argparse
import fcntl
import getpass
import hashlib
import json
import os
import re
import secrets
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import tomllib
import warnings
from contextlib import closing, redirect_stdout
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path("installation")
INTERNAL = ("ingest_token", "read_token", "admin_token", "ingress_token", "pseudonym_salt")
PERSONAS = ("north-quay", "helios-grid", "marlow-freight")
PROJECT = "decoyloom-local"
IMAGE = "decoyloom:private-install"
XSIAM = r"https://api-[a-z0-9-]+\.xdr\.[a-z0-9.-]+\.paloaltonetworks\.com/logs/v1/event"


class SetupError(ValueError):
    """Fixed operator messages safe to display without raw parser input."""


def choose(label, options):
    while True:
        print(label)
        for i, item in enumerate(options, 1):
            print(
                f"  {i}. " + ("Continue with ChatGPT (plan preview)" if item == "chatgpt" else item)
            )
        value = input("Choice [1] ").strip() or "1"
        if value in map(str, range(1, len(options) + 1)):
            return options[int(value) - 1]


def yes(label):
    return input(label + " [y/N] ").strip().lower() in ("y", "yes")


def key(label):
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        token = getpass.getpass(label + " (hidden) ").strip()
    if not re.fullmatch(r"[!-~]{1,4096}", token):
        raise SetupError("A nonempty token without whitespace is required.")
    return token


def receiver(kind, files):
    if kind == "none":
        return
    url = input("Fixed collector URL without credentials or query ").strip()
    parsed = urlsplit(url)
    scheme = "syslog+tls" if kind == "syslog" else "https"
    if (
        not url.startswith(scheme + "://")
        or not parsed.hostname
        or parsed.port == 0
        or not re.fullmatch(r"[!-~]{1,2048}", url)
        or any(c in url for c in '?#@\\"')
        or (kind == "syslog" and parsed.path)
    ):
        raise SetupError("Use HTTPS or syslog+tls://host:port for the selected transport.")
    if kind == "xsiam":
        if not re.fullmatch(XSIAM, url):
            raise SetupError("Expected the XSIAM HTTPS event collector endpoint.")
        files["collector_url"] = url
        files["collector_token"] = key("XSIAM collector token without Basic")
    else:
        prefix = f"collectors/{kind}/"
        config = f"url = {json.dumps(url)}"
        if kind == "https":
            config += "\nbearer = true"
            files[prefix + "bearer"] = key("Collector bearer token")
        files[prefix + "receiver.toml"] = config


def workspace():
    previous = ROOT / ".env"
    lines = previous.read_text().splitlines() if previous.is_file() else []
    saved = dict(
        line.split("=", 1)
        for line in lines
        if line.startswith(("DECOY_PERSONA=", "DECOY_ORG_NAME="))
    )
    templates = sorted(PERSONAS, key=lambda slug: slug != saved.get("DECOY_PERSONA"))
    template = choose("Workspace template", templates)
    default = template.replace("-", " ").title()

    def valid(name):
        return len(name) <= 40 and re.fullmatch(r"[A-Za-z][A-Za-z0-9]*(?:[ -][A-Za-z0-9]+)*", name)

    if template == saved.get("DECOY_PERSONA") and valid(saved.get("DECOY_ORG_NAME", "")):
        default = saved["DECOY_ORG_NAME"]
    while True:
        name = input(f"Public organization name [{default}] ").strip() or default
        if valid(name):
            return template, name
        print(
            "Start with a letter. Use up to 40 ASCII letters or digits with single spaces "
            "or hyphens between words."
        )


def interview():
    files = {}
    env = {
        "APP_UID": os.getuid(),
        "APP_GID": os.getgid(),
        "SENSOR_BIND": "127.0.0.1",
        "DEPLOYMENT_PROFILE": "local",
        "JEV_MODEL": "jev-1.16.0",
        "JEV_PSEUDONYMIZE_IPS": "true",
    }
    template, name = workspace()
    env["DECOY_PERSONA"] = template
    env["DECOY_ORG_NAME"] = name
    print("Cloud providers receive selected evidence and may charge for calls.")
    provider = choose("Automatic investigations", ("local", "off", "openai", "claude", "chatgpt"))
    env["INVESTIGATOR_PROVIDER"] = provider
    modes = ("local", "off")
    if provider in ("openai", "claude"):
        model = input("Structured output model ID ").strip()
        if not re.fullmatch(r"[a-zA-Z0-9._-]{1,100}", model):
            raise SetupError("Invalid model ID.")
        env["INVESTIGATOR_MODEL"] = model
    if provider in ("chatgpt", "openai", "claude"):
        budget = input("Shared calls per hour, 0 to 100 [10] ").strip() or "10"
        if not re.fullmatch(r"[0-9]{1,3}", budget) or int(budget) > 100:
            raise SetupError("Invalid call budget.")
        env["INVESTIGATOR_HOURLY_BUDGET"] = int(budget)
        if provider != "chatgpt":
            files["investigator_key"] = key(provider + " API key")
        modes += ("advisor",)
    env["ARCHITECT_MODE"] = choose("Scheduled deception planning", modes)
    jev = yes("Enable TypeSafe Jev for pseudonymized session analysis?")
    env["JEV_ENABLED"] = str(jev).lower()
    files["typesafe_api_key"] = key("TypeSafe API key") if jev else ""
    kind = choose(
        "Stage CEF forwarding (never starts automatically)", ("none", "xsiam", "https", "syslog")
    )
    receiver(kind, files)
    events = kind != "none" and yes("Include individual events and all alert levels?")
    tokens = [v for k, v in files.items() if v and k != "collector_url" and not k.endswith(".toml")]
    if len(set(tokens)) != len(tokens):
        raise SetupError("Use distinct provider and collector keys.")
    return env, files, {"receiver": kind, "events": events}


def write(path, text):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as out:
        out.write(text)
    os.replace(out.name, path)


def configure(env, files, options):
    folder = ROOT / "secrets"
    for dest in (
        "collector_url",
        "collectors/https/receiver.toml",
        "collectors/syslog/receiver.toml",
    ):
        if (
            dest in files
            and (folder / dest).exists()
            and (folder / dest).read_text() != files[dest]
        ):
            raise SetupError("Receiver address is pinned. Use a separate named receiver.")
    for name in INTERNAL:
        path = folder / name
        if not path.exists():
            if (ROOT / "settings.json").exists():
                raise SetupError("Missing internal credential. Restore your backup.")
            write(path, secrets.token_urlsafe(48) + "\n")
    for service in ("control", "sensor"):
        (ROOT / "data" / service).mkdir(mode=0o700, parents=True, exist_ok=True)
    for name, value in files.items():
        write(folder / name, value)
    write(ROOT / ".env", "".join(f"{k}={v}\n" for k, v in env.items()))
    write(ROOT / "settings.json", json.dumps(options))


def docker(*args, capture=False):
    clean = {k: os.environ[k] for k in ("PATH", "HOME", "XDG_RUNTIME_DIR") if k in os.environ}
    return subprocess.run(
        ["docker", *args],
        env=clean,
        check=True,
        text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
        timeout=10 if capture else None,
    ).stdout


def compose(refresh=True):
    if refresh:
        base = Path("compose.yaml").read_text().replace("decoyloom:0.2.0", IMAGE)
        write(ROOT / "compose.yaml", base)
    args = [
        "compose",
        "-p",
        PROJECT,
        "--env-file",
        str(ROOT / ".env"),
        "-f",
        str(ROOT / "compose.yaml"),
    ]
    env = (ROOT / ".env").read_text()
    if "INVESTIGATOR_PROVIDER=chatgpt" in env.splitlines():
        if refresh:
            write(ROOT / "chatgpt.yaml", Path("compose.chatgpt.yaml").read_text())
        args += ["-f", str(ROOT / "chatgpt.yaml")]
    elif "INVESTIGATOR_MODEL=" in env:
        if refresh:
            write(ROOT / "advisor.yaml", Path("compose.advisor.yaml").read_text())
        args += ["-f", str(ROOT / "advisor.yaml")]
    services = json.loads(docker(*args, "config", "--format", "json", capture=True))["services"]
    ports = sorted(
        (name, p.get("host_ip"), str(p["published"]))
        for name, s in services.items()
        for p in s.get("ports", [])
    )
    if ports != [("control", "127.0.0.1", "8081"), ("ingress", "127.0.0.1", "8080")]:
        raise SetupError("Unexpected published ports.")
    return args


def credential_problem():
    folder = ROOT / "secrets"
    if folder.is_symlink() or not folder.is_dir():
        return "Internal credential directory missing or unsafe."
    seen = set()
    for name in INTERNAL:
        path = folder / name
        if path.is_symlink() or not path.is_file():
            return f"Missing or linked credential {name}. Restore from private backup."
        info = path.stat()
        if info.st_uid != os.getuid() or info.st_nlink != 1 or info.st_mode & 0o077:
            return f"Unsafe credential {name}. Check ownership, links and mode 0600."
        if not 32 <= info.st_size <= 4096:
            return f"Invalid credential length for {name}."
        token = path.read_bytes().strip()
        if len(token) < 32 or token in seen:
            return f"Invalid or duplicate credential {name}."
        seen.add(token)
    return None


def preflight():
    if shutil.disk_usage(ROOT).free < 256 * 1024**2:
        return "Low disk space. Add capacity before restarting. Preserve evidence."
    return credential_problem()


def baseline():
    return ROOT / ".last-good.env"


def private_file(path):
    if path.is_symlink() or not path.is_file():
        return False
    info = path.stat()
    return info.st_uid == os.getuid() and info.st_nlink == 1 and not info.st_mode & 0o077


def check_drift():
    saved = baseline()
    if saved.is_symlink() or (saved.exists() and not private_file(saved)):
        raise SetupError("Unsafe settings snapshot. Check owner and permissions.")
    env = ROOT / ".env"
    if not private_file(env):
        raise SetupError("Missing or unsafe .env. Restore it from a private backup or use repair.")
    if not saved.exists() and expected_sensor() != "sensor-1":
        raise SetupError(
            "Unrecognized sensor identity. Restore the original wizard .env before startup."
        )
    if saved.exists() and env.read_bytes() != saved.read_bytes():
        raise SetupError(
            "Configuration drift. Use repair to restore before making changes with configure."
        )


def fingerprint():
    names = (".env", "compose.yaml", "advisor.yaml", "chatgpt.yaml", "settings.json")
    return {
        name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
        for name in names
        if (ROOT / name).exists()
    }


def image_id():
    digest = docker("image", "inspect", IMAGE, "--format", "{{.Id}}", capture=True).strip()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise SetupError("Unable to identify the installed image.")
    return digest


def remember():
    snapshot = {"version": 1, "files": fingerprint(), "image": image_id()}
    write(ROOT / ".guardian.json", json.dumps(snapshot))
    write(baseline(), (ROOT / ".env").read_text())


def probe(args, role):
    # Runs inside the service namespace, including on earlier wizard images.
    # No proxies, redirects, host ports or application credentials.
    port = 8081 if role == "control" else 8080
    code = (
        "import http.client,sys;"
        f"c=http.client.HTTPConnection('127.0.0.1',{port},timeout=2);"
        "c.request('GET','/healthz');sys.exit(0 if c.getresponse().status==200 else 1)"
    )
    try:
        docker(*args, "exec", "-T", role, "/app/.venv/bin/python", "-I", "-c", code, capture=True)
        return True
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return False


def database_checks(*, activating=False, since=None):
    problems = []
    for role, name in (("sensor", "spool.db"), ("control", "events.db")):
        path = ROOT / "data" / role / name
        try:
            if path.is_symlink() or not path.is_file():
                raise OSError
            # Open existing files only. Test the write lock without changing evidence.
            with closing(
                sqlite3.connect(path.resolve().as_uri() + "?mode=rw", uri=True, timeout=1)
            ) as db:
                db.execute("BEGIN IMMEDIATE")
                db.rollback()
                if role == "sensor":
                    pending = db.execute("SELECT count(*) FROM pending").fetchone()[0]
                    dead = db.execute("SELECT count(*) FROM dead").fetchone()[0]
                    overflow = db.execute(
                        "SELECT value FROM counters WHERE name='overflow'"
                    ).fetchone()
                    if pending and not activating:
                        problems.append("Sensor delivery backlog.")
                    if not activating and overflow and overflow[0]:
                        print("Warning: historical sensor overflow. Review evidence.")
                    if not activating and (dead or not overflow):
                        problems.append("Sensor quarantine or missing counter. Review evidence.")
                else:
                    deadline = time.monotonic() + (35 if since else 0)
                    while True:
                        fresh = db.execute(
                            "SELECT 1 FROM sensor_delivery WHERE sensor_id=? AND failed=0 "
                            "AND pending < 10000 AND julianday(received_at)>=julianday(?) "
                            "AND (julianday('now')-julianday(received_at))*86400 BETWEEN -1 AND 45",
                            (expected_sensor(), since or "1970-01-01"),
                        ).fetchone()
                        if fresh or time.monotonic() >= deadline:
                            break
                        time.sleep(1)
                    if not fresh:
                        problems.append("Expected sensor heartbeat missing, stale or degraded.")
                    if (
                        not activating
                        and "INVESTIGATOR_PROVIDER=off"
                        not in (ROOT / ".env").read_text().splitlines()
                    ):
                        stuck = db.execute(
                            "SELECT 1 FROM agent_jobs WHERE report IS NULL AND "
                            "julianday(queued)<julianday('now','-5 minutes') LIMIT 1"
                        ).fetchone()
                        if stuck:
                            problems.append("Investigator jobs pending over five minutes.")
        except (sqlite3.Error, OSError):
            problems.append(f"{role} database missing, unavailable or write locked.")
    return problems


def expected_sensor():
    return next(
        (
            line.partition("=")[2]
            for line in (ROOT / ".env").read_text().splitlines()
            if line.startswith("SENSOR_ID=")
        ),
        "sensor-1",
    )


def service_states(args):
    rows = docker(*args, "ps", "--all", "--format", "json", capture=True)
    records = (
        json.loads(rows)
        if rows.lstrip().startswith("[")
        else [json.loads(line) for line in rows.splitlines() if line.strip()]
    )
    return {row["Service"]: row for row in records}


def diagnose(args, *, strict=False, activating=False, since=None):
    """Report fixed fields only. Startup retry and doctor success are distinct."""
    issue = preflight()
    if issue:
        print(issue)
        return False
    services = service_states(args)
    retry = False
    healthy = True
    for role in ("control", "sensor", "ingress"):
        row = services.get(role, {})
        state = row.get("State")
        health = row.get("Health")
        if state == "running" and health == "healthy":
            if strict and not probe(args, role):
                print(role, "loopback HTTP probe failed.")
                healthy = False
            else:
                print(role, "healthy")
            continue
        healthy = False
        if state == "restarting" or (state == "running" and health in ("starting", "unhealthy")):
            print(role, "recovering or unhealthy. Check memory limits and service configuration.")
            retry = True
        elif state == "exited":
            print(role, "stopped. Check exit status with ./install.sh status.")
        else:
            print(role, "not running. Check dependencies, local ports and installed image.")
    if not strict:
        return retry
    if not healthy:
        return False
    actual = docker(*args, "exec", "-T", "sensor", "printenv", "SENSOR_ID", capture=True)
    if actual.strip() != expected_sensor():
        print("Running sensor identity differs from expected configuration.")
        return False
    problems = database_checks(activating=activating, since=since)
    for problem in problems:
        print(problem)
    return not problems


def guardian():
    """One bounded reconciliation pass. A host timer owns the schedule."""
    check_drift()
    manifest = ROOT / ".guardian.json"
    if not private_file(manifest) or json.loads(manifest.read_text()) != {
        "version": 1,
        "files": fingerprint(),
        "image": image_id(),
    }:
        raise SetupError("Guardian configuration mismatch. Review settings before starting.")
    issue = preflight()
    if issue:
        raise SetupError(issue)
    args = compose(refresh=False)
    states = service_states(args)
    roles = ("control", "sensor", "ingress")
    stopped, unhealthy = [], []
    for role in roles:
        row = states.get(role, {})
        state = row.get("State")
        if state in ("exited", "created", None):
            stopped.append(role)
        elif state == "running" and row.get("Health") == "unhealthy":
            unhealthy.append(role)
        elif state != "running" or row.get("Health") != "healthy":
            # Never race Docker startup or unpause an operator's maintenance.
            return
    if not stopped and not unhealthy:
        return
    budget = ROOT / ".guardian-attempts"
    now = time.time()
    attempts = (
        [t for t in json.loads(budget.read_text()) if now - t < 900] if budget.exists() else []
    )
    if len(attempts) >= 3:
        raise SetupError("Guardian retry budget exhausted. Check doctor.")
    write(budget, json.dumps([*attempts, now]))
    print("CEF:0|Decoyloom|Host|1|system.recovery_started|recovery_started|5|", flush=True)
    if unhealthy:
        docker(*args, "restart", "--no-deps", *unhealthy)
    docker(
        *args,
        "up",
        "-d",
        "--no-recreate",
        "--no-build",
        "--pull",
        "never",
        "--wait",
        "--wait-timeout",
        "150",
    )
    if not diagnose(args, strict=True, activating=True, since=datetime.now(UTC).isoformat()):
        raise SetupError("Guardian could not verify recovery. Check doctor.")
    print("CEF:0|Decoyloom|Host|1|system.recovered|recovered|3|")


def repair():
    issue = preflight()
    if issue:
        raise SetupError(issue)
    saved = baseline()
    if not private_file(saved):
        raise SetupError("No safe last-good settings. Use configure or restore a private backup.")
    if not yes("Restore saved settings and restart all three services, including stopped ones?"):
        return
    write(ROOT / ".env", saved.read_text())
    args = compose(refresh=False)
    since = start(args, True)
    if not diagnose(args, strict=True, activating=True, since=since):
        raise SetupError("Repair incomplete. Check doctor before resuming.")
    print("Saved settings restored. Health checks passed.")


def start(args, recreate):
    command = [
        *args,
        "up",
        "-d",
        *(["--force-recreate"] if recreate else []),
        "--no-build",
        "--pull",
        "never",
        "--wait",
        "--wait-timeout",
        "150",
    ]
    try:
        docker(*command)
    except subprocess.CalledProcessError:
        if not diagnose(args):
            raise
        print("Giving the service supervisor time to recover. Retrying startup once.")
        time.sleep(15)
        docker(*(arg for arg in command if arg != "--force-recreate"))
    return datetime.now(UTC).isoformat()


def forward(options):
    kind = options["receiver"]
    if kind == "none":
        raise SetupError("Configure a receiver first.")
    args = [
        "uv",
        "run",
        "--frozen",
        "python",
        "scripts/forward_http.py",
        "--send",
        "--follow",
        "--after",
        "0",
    ]
    if kind != "xsiam":
        args += ["--receiver", kind]
    if options["events"]:
        args += ["--events-after", "0"]
    dest = "collector_url" if kind == "xsiam" else f"collectors/{kind}/receiver.toml"
    try:
        raw = (ROOT / "secrets" / dest).read_text().strip()
        url = raw if kind == "xsiam" else tomllib.loads(raw)["url"]
        if not isinstance(url, str) or any(ord(char) < 33 for char in url):
            raise ValueError
        target = urlsplit(url)
        if (
            not target.hostname
            or target.username is not None
            or target.scheme not in ("https", "syslog+tls")
        ):
            raise ValueError
        host = f"[{target.hostname}]" if ":" in target.hostname else target.hostname
        port = f":{target.port}" if target.port is not None else ""
    except (OSError, KeyError, ValueError):
        raise SetupError("Invalid receiver address.") from None
    print("Receiver origin", f"{target.scheme}://{host}{port}")
    scope = "events and alerts" if options["events"] else "high and critical alerts"
    if yes(f"Send retained and future {scope} from the saved cursor to this receiver?"):
        os.environ["HONEYPOT_FORWARD_HOME"] = str(ROOT.resolve())
        os.execvp("uv", args)


def chatgpt(command, folder):
    if not shutil.which("uv"):
        raise SetupError("Install uv for ChatGPT sign-in.")
    completed = subprocess.run(
        ["uv", "run", "--frozen", "python", "-m", "decoyloom.chatgpt", command, str(folder)],
        check=False,
    )
    if completed.returncode:
        raise SetupError("ChatGPT " + command + " did not complete. See the message above.")


def sign_in():
    folder = ROOT / "secrets/chatgpt"
    if ROOT.exists():
        chatgpt("login", folder)
    else:
        # A cancelled first sign-in must not block a fresh installation.
        with tempfile.TemporaryDirectory(dir=".", prefix=".signin-") as scratch:
            pending = Path(scratch) / "chatgpt"
            chatgpt("login", pending)
            folder.parent.mkdir(mode=0o700, parents=True)
            pending.rename(folder)
    model = json.loads((folder / "session.json").read_text())["model"]
    if not re.fullmatch(r"[a-zA-Z0-9._-]{1,100}", model):
        raise SetupError("Invalid ChatGPT model")
    return model


def load_image():
    if Path("image.tar").is_file():
        docker("load", "-i", "image.tar")
    else:
        docker("build", "-t", IMAGE, ".")


def upgrade():
    """Restore the installed service definitions and image on failed activation."""
    # Do not touch the live evidence databases or OAuth grant during rollback.
    paths = [ROOT / name for name in ("compose.yaml", "advisor.yaml", "chatgpt.yaml")]
    previous = {p: p.read_text() if p.exists() else None for p in paths}
    old_args = compose(refresh=False)
    running = docker(*old_args, "ps", "--status", "running", "--services", capture=True)
    services = set(running.split())
    if services and services != {"sensor", "control", "ingress"}:
        raise SetupError("Repair or stop the partial stack before upgrading.")
    image = image_id()
    backup = "decoyloom:rollback-" + secrets.token_hex(8)
    docker("image", "tag", image, backup)
    activating = False
    try:
        load_image()
        args = compose()
        activating = True
        since = start(args, False)
        if not diagnose(args, strict=True, activating=True, since=since):
            raise SetupError("Post-upgrade checks failed.")
        remember()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, KeyboardInterrupt):
        print("Upgrade failed. Restoring the previous image and service definitions.")
        try:
            for path, content in previous.items():
                if content is None:
                    path.unlink(missing_ok=True)
                else:
                    write(path, content)
            docker("image", "tag", backup, IMAGE)
            if activating:
                if services:
                    start(old_args, True)
                else:
                    docker(*old_args, "stop")
        except (OSError, ValueError, KeyError, subprocess.SubprocessError, KeyboardInterrupt):
            raise SetupError(
                f"Recovery incomplete. Preserve {backup} and use your backup."
            ) from None
        raise SetupError(
            "Previous release restored. Check the upgrade error before retrying."
        ) from None
    docker("image", "rm", backup)


def reconfigure(env, files, options):
    """Keep operator files private and restore them if activation fails."""
    old_args = compose(refresh=False)
    running = docker(*old_args, "ps", "--status", "running", "--services", capture=True)
    services = set(running.split())
    if services and services != {"sensor", "control", "ingress"}:
        raise SetupError("Repair or stop the partial stack before reconfiguring.")
    paths = [
        ROOT / file
        for file in (".env", "settings.json", "compose.yaml", "advisor.yaml", "chatgpt.yaml")
    ]
    paths.extend(ROOT / "secrets" / name for name in files)
    previous = {p: p.read_text() if p.exists() else None for p in paths}
    activating = False
    try:
        configure(env, files, options)
        args = compose()
        activating = True
        since = start(args, True)
        if not diagnose(args, strict=True, activating=True, since=since):
            raise SetupError("Post-configuration checks failed.")
        remember()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, KeyboardInterrupt):
        print("Configuration failed. Restoring previous settings.")
        try:
            for path, content in previous.items():
                if content is None:
                    path.unlink(missing_ok=True)
                else:
                    write(path, content)
            if activating:
                if services:
                    start(old_args, True)
                else:
                    docker(*old_args, "stop")
        except (OSError, ValueError, KeyError, subprocess.SubprocessError, KeyboardInterrupt):
            raise SetupError("Recovery incomplete. Restore from your private backup.") from None
        raise SetupError("Previous settings restored. Check doctor before retrying.") from None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "command",
        nargs="?",
        default="install",
        choices=(
            "install",
            "configure",
            "upgrade",
            "start",
            "stop",
            "status",
            "doctor",
            "repair",
            "guardian",
            "maintenance",
            "self-test",
            "forward",
            "chatgpt-status",
            "chatgpt-logout",
        ),
    )
    parser.add_argument(
        "--cef", action="store_true", help="Print one local CEF health result with doctor."
    )
    parser.add_argument("--sensor-id", help="Explicit sensor identity for install or configure.")
    args = parser.parse_args()
    if args.sensor_id is not None and (
        args.command not in ("install", "configure")
        or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,79}", args.sensor_id)
    ):
        parser.error("Use --sensor-id with install or configure and a valid identifier.")
    if args.cef and args.command != "doctor":
        parser.error("--cef requires doctor")
    if args.cef:
        success = False
        try:
            with redirect_stdout(sys.stderr):
                dispatch(args.command)
            success = True
        finally:
            code, severity = ("healthy", 1) if success else ("health_check_failed", 8)
            print(f"CEF:0|Decoyloom|Host|1|system.{code}|{code}|{severity}|")
        return
    dispatch(args.command, args.sensor_id)


def dispatch(cmd, sensor_id=None):
    if cmd == "self-test":
        if os.getuid() == 0:
            raise SetupError("Run self-test as a non-root user.")
        return subprocess.run(
            ["uv", "run", "--frozen", "python", "scripts/benchmark_local.py", "--outage"],
            check=True,
            env={k: os.environ[k] for k in ("PATH", "HOME", "XDG_RUNTIME_DIR") if k in os.environ},
        )
    if cmd == "forward":
        return operate(cmd, sensor_id)
    # Lock the checkout even during initial installation.
    handle = os.open(".", os.O_DIRECTORY)
    try:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if cmd == "guardian":
                return
            raise SetupError("Another installer operation is running.") from None
        return operate(cmd, sensor_id)
    finally:
        os.close(handle)


def operate(cmd, sensor_id=None):
    os.umask(0o077)
    if os.getuid() == 0 or os.getgid() == 0:
        raise SetupError("Use a non-root account with Docker access.")
    if ROOT.is_symlink() or (
        ROOT.exists() and (ROOT.stat().st_uid != os.getuid() or ROOT.stat().st_mode & 0o077)
    ):
        raise SetupError("Use a private installation directory owned by this user.")
    marker = ROOT / "settings.json"
    if cmd == "install" and ROOT.exists():
        raise SetupError("Installation directory exists. Use configure, start or upgrade.")
    if cmd != "install" and not marker.exists():
        raise SetupError("Run ./install.sh in a clean checkout first.")
    if cmd in ("maintenance", "stop"):
        write(ROOT / ".maintenance", "paused")
        if cmd == "maintenance":
            return
    if cmd == "guardian" and os.path.lexists(ROOT / ".maintenance"):
        return
    print("Decoyloom   /   Private Linux installation   /   127.0.0.1")
    if cmd.startswith("chatgpt-"):
        return chatgpt(cmd.split("-")[1], ROOT / "secrets/chatgpt")
    if cmd == "forward":
        return forward(json.loads(marker.read_text()))
    docker("compose", "version", capture=True)
    if (
        not docker("context", "inspect", "--format", "{{.Endpoints.docker.Host}}", capture=True)
        .strip()
        .startswith("unix://")
    ):
        raise SetupError("Use a local Docker Engine.")
    docker("info", capture=True)
    if cmd == "guardian":
        try:
            return guardian()
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            print("CEF:0|Decoyloom|Host|1|system.recovery_failed|recovery_failed|8|")
            raise
    if cmd == "repair":
        return repair()
    if cmd in ("doctor", "start", "upgrade", "configure"):
        check_drift()
    if cmd in ("start", "upgrade", "configure"):
        issue = preflight()
        if issue:
            raise SetupError(issue)
    if cmd == "install":
        if docker(
            "ps", "-aq", "--filter", f"label=com.docker.compose.project={PROJECT}", capture=True
        ).strip():
            raise SetupError("This host already has a wizard installation.")
        for port in (8080, 8081):
            with socket.socket() as sock:
                try:
                    sock.bind(("127.0.0.1", port))
                except OSError:
                    raise SetupError(
                        f"Loopback port {port} unavailable. Use a clean host."
                    ) from None
    if cmd in ("install", "configure"):
        if not sys.stdin.isatty():
            raise SetupError("Use a private interactive terminal.")
        previous_id = expected_sensor() if cmd == "configure" else "sensor-1"
        if (
            sensor_id
            and sensor_id != previous_id
            and not yes(
                f"Label future evidence with sensor ID {sensor_id}? Historical IDs stay unchanged."
            )
        ):
            return
        env, files, options = interview()
        env["SENSOR_ID"] = sensor_id or previous_id
        print("Decoy 127.0.0.1:8080    Private control 127.0.0.1:8081")
        print(
            env["DECOY_ORG_NAME"],
            env["DECOY_PERSONA"],
            "Investigator",
            env["INVESTIGATOR_PROVIDER"],
            "Planner",
            env["ARCHITECT_MODE"],
            "Jev",
            env["JEV_ENABLED"],
            "CEF",
            options["receiver"],
        )
        if not yes("Save these settings and start or recreate services?"):
            return
        if env["INVESTIGATOR_PROVIDER"] == "chatgpt":
            env["INVESTIGATOR_MODEL"] = sign_in()
        if cmd == "configure":
            reconfigure(env, files, options)
            print("Configuration applied. Health checks passed.")
            return
        configure(env, files, options)
    if cmd == "upgrade":
        if yes("Recreate services from this release after backing up evidence?"):
            upgrade()
            print("Upgrade complete. All services are healthy.")
        return
    args = compose(refresh=cmd == "install")
    if cmd == "doctor":
        if not diagnose(args, strict=True):
            raise SystemExit(1)
        return
    if cmd in ("status", "stop"):
        return docker(*args, "ps" if cmd == "status" else "stop")
    if cmd == "install":
        load_image()
    since = start(args, False)
    if not diagnose(args, strict=True, activating=True, since=since):
        raise SetupError("Startup health checks failed. Run doctor before retrying.")
    remember()
    (ROOT / ".maintenance").unlink(missing_ok=True)
    print("Healthy. Open http://127.0.0.1:8080/  |  Private MCP http://127.0.0.1:8081/mcp")
    if json.loads(marker.read_text())["receiver"] != "none":
        print("CEF is staged. Run ./install.sh forward separately to confirm delivery.")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        sys.exit("Cancelled.")
    except (ValueError, OSError, getpass.GetPassWarning, subprocess.SubprocessError) as exc:
        sys.exit(
            str(exc)
            if isinstance(exc, SetupError)
            else "Setup failed. Check prerequisites and Docker status."
        )

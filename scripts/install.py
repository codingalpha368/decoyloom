"""Private, loopback-only Compose installer. Requires no Python packages."""

import argparse
import getpass
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import tomllib
import warnings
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


def diagnose(args):
    """Report only fixed status fields. Never include Docker logs or environment."""
    if shutil.disk_usage(ROOT).free < 256 * 1024**2:
        print("Low disk space. Add capacity before restarting. Preserve the evidence directory.")
        return False
    for name in INTERNAL:
        path = ROOT / "secrets" / name
        if not path.is_file() or not path.stat().st_size or path.stat().st_mode & 0o077:
            print(f"Check private credential {name}. Restore missing files from backup.")
            return False
    rows = docker(*args, "ps", "--all", "--format", "json", capture=True)
    records = (
        json.loads(rows)
        if rows.lstrip().startswith("[")
        else [json.loads(line) for line in rows.splitlines() if line.strip()]
    )
    services = {row["Service"]: row for row in records}
    retry = False
    for role in ("control", "sensor", "ingress"):
        row = services.get(role, {})
        state = row.get("State")
        health = row.get("Health")
        if state == "running" and health == "healthy":
            print(role, "healthy")
        elif state == "restarting" or (state == "running" and health in ("starting", "unhealthy")):
            print(role, "recovering or unhealthy. Check memory limits and service configuration.")
            retry = True
        elif state == "exited":
            print(role, "stopped. Check exit status with ./install.sh status.")
        else:
            print(role, "not running. Check dependencies, local ports and installed image.")
    return retry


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
    image = docker("image", "inspect", IMAGE, "--format", "{{.Id}}", capture=True).strip()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        raise SetupError("Unable to identify the installed image.")
    backup = "decoyloom:rollback-" + secrets.token_hex(8)
    docker("image", "tag", image, backup)
    activating = False
    try:
        load_image()
        args = compose()
        activating = True
        start(args, False)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError, KeyboardInterrupt):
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
        except (OSError, ValueError, KeyError, subprocess.CalledProcessError, KeyboardInterrupt):
            raise SetupError(
                f"Recovery incomplete. Preserve {backup} and use your backup."
            ) from None
        raise SetupError(
            "Previous release restored. Check the upgrade error before retrying."
        ) from None
    docker("image", "rm", backup)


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
            "forward",
            "chatgpt-status",
            "chatgpt-logout",
        ),
    )
    cmd = parser.parse_args().command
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
    print("Decoyloom   /   Private Linux installation   /   127.0.0.1")
    if cmd.startswith("chatgpt-"):
        return chatgpt(cmd.split("-")[1], ROOT / "secrets/chatgpt")
    if cmd == "forward":
        return forward(json.loads(marker.read_text()))
    docker("compose", "version")
    if (
        not docker("context", "inspect", "--format", "{{.Endpoints.docker.Host}}", capture=True)
        .strip()
        .startswith("unix://")
    ):
        raise SetupError("Use a local Docker Engine.")
    docker("info", capture=True)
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
        env, files, options = interview()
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
        configure(env, files, options)
    if cmd == "upgrade":
        if yes("Recreate services from this release after backing up evidence?"):
            upgrade()
            print("Upgrade complete. All services are healthy.")
        return
    args = compose(refresh=cmd in ("install", "configure"))
    if cmd == "doctor":
        diagnose(args)
        return
    if cmd in ("status", "stop"):
        return docker(*args, "ps" if cmd == "status" else "stop")
    if cmd == "install":
        load_image()
    start(args, cmd == "configure")
    print("Healthy. Open http://127.0.0.1:8080/  |  Private MCP http://127.0.0.1:8081/mcp")
    if json.loads(marker.read_text())["receiver"] != "none":
        print("CEF is staged. Run ./install.sh forward separately to confirm delivery.")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        sys.exit("Cancelled.")
    except (ValueError, OSError, getpass.GetPassWarning, subprocess.CalledProcessError) as exc:
        sys.exit(
            str(exc)
            if isinstance(exc, SetupError)
            else "Setup failed. Check prerequisites and Docker status."
        )

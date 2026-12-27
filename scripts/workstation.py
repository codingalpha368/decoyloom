#!/usr/bin/env python3
"""Local workstation helper. Run from a trusted checkout after uv sync --frozen."""

import http.client
import ipaddress
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

# Keep the bootstrap usable with plain python3 -I before starting any tools.
base = Path.home() / ".local/share"
home = base / "decoyloom/workstation"
legacy = base / "north-quay"
if legacy.is_dir() and not home.exists():
    home = legacy
root = Path(__file__).resolve().parents[1]
tools = root / "scripts"
python = root / ".venv/bin/python"
cmd = sys.argv[1:] or ["summary"]


def prepare():
    if home.exists() and any(home.iterdir()):
        sys.exit("Existing workstation preserved. Use a fresh home for initial setup.")
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    home.chmod(0o700)
    image = (
        "decoyloom:"
        + subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
    )
    subprocess.run(["docker", "build", "-t", image, "."], cwd=root, check=True)
    subprocess.run([root / ".venv/bin/decoyloom", "init"], cwd=home, check=True)
    with (home / ".env").open("a") as out:
        out.write("RELEASE_IMAGE=" + image + "\n")
    for name in ("compose.yaml", "compose.vlan.yaml"):
        shutil.copyfile(root / name, home / name)
    shutil.copyfile(root / "examples/compose.workstation.yaml", home / "compose.override.yaml")
    config = json.loads((root / "examples/mcp-stdio.json").read_text())
    server = config["mcpServers"]["decoyloom-control"]
    server["command"] = str(root / ".venv/bin/decoyloom")
    server["env"]["READ_TOKEN_FILE"] = str(home / "secrets/read_token")
    (home / "owner-mcp.json").write_text(json.dumps(config, indent=2) + "\n")


def vlan_config(interface, address):
    device = ipaddress.IPv4Interface(address)
    if not any(
        device.network.subnet_of(ipaddress.IPv4Network(net))
        for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    ):
        sys.exit("Use a private IPv4 interface")
    links = json.loads(
        subprocess.check_output(["ip", "-j", "-4", "addr", "show", "dev", interface])
    )
    if not any(
        a["local"] == str(device.ip) and a["prefixlen"] == device.network.prefixlen
        for link in links
        for a in link["addr_info"]
    ):
        sys.exit("Approved address unavailable")
    return device


if cmd == ["prepare"]:
    os.umask(0o077)
    prepare()
    sys.exit(0)
if not home.is_dir() or home.stat().st_mode & 0o077 or home.stat().st_uid != os.getuid():
    sys.exit("Run prepare first. A private workstation directory is required.")
if cmd in (["jev-on"], ["jev-off"]):
    import getpass
    import re
    import tempfile

    enabled = cmd == ["jev-on"]
    key = home / "secrets/typesafe_api_key"
    if enabled and not key.read_text().strip():
        if not sys.stdin.isatty():
            sys.exit("Use a private terminal to enter the TypeSafe key.")
        value = getpass.getpass("TypeSafe API key (hidden): ").strip()
        if not value or any(c.isspace() for c in value):
            sys.exit("Missing or invalid key")
        with tempfile.NamedTemporaryFile(mode="w", dir=key.parent, delete=False) as out:
            out.write(value)
        os.replace(out.name, key)
    path = home / ".env"
    target = "true" if enabled else "false"
    contents, count = re.subn(r"(?m)^JEV_ENABLED=.*$", "JEV_ENABLED=" + target, path.read_text())
    if count != 1:
        sys.exit("Check local JEV_ENABLED configuration")
    with tempfile.NamedTemporaryFile(mode="w", dir=home, delete=False) as out:
        out.write(contents)
    os.replace(out.name, path)
    os.environ["JEV_ENABLED"] = target
    subprocess.run(
        [
            "docker",
            "compose",
            "-p",
            "north-quay-local",
            "-f",
            "compose.yaml",
            "-f",
            "compose.override.yaml",
            "up",
            "--no-deps",
            "--force-recreate",
            "--no-build",
            "--wait",
            "-d",
            "control",
        ],
        cwd=home,
        check=True,
    )
    print("Jev enabled:", enabled, ". Budget: one evaluation per hour.")
    sys.exit(0)
lab_unit = "north-quay-extreme.service"
if cmd[:1] in (["extreme-on"], ["vlan-on"]):
    if len(cmd) != 3:
        sys.exit("Supply the approved interface and IPv4 address with prefix")
    interface, address = cmd[1:]
    device = vlan_config(interface, address)
    if cmd[0] == "extreme-on":
        sys.exit(
            subprocess.call(
                [
                    "systemd-run",
                    "--user",
                    "--unit=" + lab_unit,
                    "--collect",
                    "--property=NoNewPrivileges=yes",
                    "--property=UMask=0077",
                    "--property=MemoryMax=128M",
                    "--property=CPUQuota=20%",
                    python,
                    "-I",
                    tools / "extreme_lab.py",
                    "--interface",
                    interface,
                    "--address",
                    str(device),
                    "--sensor",
                    "north-quay-local",
                ]
            )
        )
    image = next(
        line.split("=", 1)[1]
        for line in (home / ".env").read_text().splitlines()
        if line.startswith("RELEASE_IMAGE=")
    )
    (home / ".vlan.env").write_text(
        f"LAN_IMAGE={image}\nLAN_ADDRESS={device.ip}\nLAN_CLIENTS={device.network}\nTRAP_NETWORK=north-quay-local_trap\nAPP_UID={os.getuid()}\nAPP_GID={os.getgid()}\n"
    )
    cmd = ["vlan-on"]
if cmd in (["extreme-off"], ["vlan-off"], ["stop"]):
    if (
        shutil.which("systemctl")
        and subprocess.call(["systemctl", "--user", "is-active", "--quiet", lab_unit]) == 0
    ):
        subprocess.run(["systemctl", "--user", "stop", lab_unit], check=True)
    if cmd == ["extreme-off"]:
        sys.exit(0)
if cmd == ["status"] and shutil.which("systemctl"):
    print(
        "Extreme Lab observer",
        subprocess.run(
            ["systemctl", "--user", "is-active", lab_unit],
            check=False,
            capture_output=True,
            text=True,
        ).stdout.strip(),
    )
vlan = [
    "docker",
    "compose",
    "-p",
    "north-quay-vlan",
    "--env-file",
    ".env",
    "--env-file",
    ".vlan.env",
    "-f",
    "compose.vlan.yaml",
]
if cmd == ["vlan-on"]:
    sys.exit(subprocess.call(vlan + ["up", "--no-build", "--wait", "-d"], cwd=home))
if cmd in (["vlan-off"], ["stop"]):
    if (home / ".vlan.env").exists():
        subprocess.run(vlan + ["down"], cwd=home, check=True)
    if cmd == ["vlan-off"]:
        sys.exit(0)
if cmd == ["status"] and (home / ".vlan.env").exists():
    subprocess.run(vlan + ["ps"], cwd=home, check=True)
if cmd in (["start"], ["stop"], ["status"]):
    action = {"start": ["up", "-d", "--wait", "--no-build"], "stop": ["stop"], "status": ["ps"]}[
        cmd[0]
    ]
    sys.exit(
        subprocess.call(
            [
                "docker",
                "compose",
                "-p",
                "north-quay-local",
                "-f",
                "compose.yaml",
                "-f",
                "compose.override.yaml",
                *action,
            ],
            cwd=home,
        )
    )
if cmd == ["investigate"]:
    print("Local test entrance at http://127.0.0.1:18080/ · Ctrl+C to stop", flush=True)
    os.execv(python, [str(python), "-I", str(tools / "local_probe.py")])
if cmd in (["dashboard"], ["resources"], ["backup"]):
    result = subprocess.call([python, "-I", tools / "console.py", *cmd], cwd=home)
    if cmd == ["resources"] and not result:
        result = subprocess.call(
            [
                "docker",
                "stats",
                "--no-stream",
                *["north-quay-local-" + s + "-1" for s in ("control", "sensor", "ingress")],
            ]
        )
    sys.exit(result)
if cmd[:1] == ["lab"] and len(cmd) == 2:
    sys.exit(
        subprocess.call(
            [python, "-I", tools / "offline_lab.py", "--planner", Path(cmd[1]).resolve()], cwd=home
        )
    )
if cmd not in (["summary"], ["activity"]):
    sys.exit(
        "Usage: decoyloom workstation [summary|activity|dashboard|investigate|backup|resources|lab|jev-on|jev-off|extreme-on|extreme-off|vlan-on|vlan-off|start|stop|status]"
    )


def read(path):
    conn = http.client.HTTPConnection("127.0.0.1", 8081, timeout=5)
    try:
        key = (home / "secrets/read_token").read_text().strip()
        conn.request("GET", path, headers={"Authorization": "Bearer " + key})
        response = conn.getresponse()
        if response.status != 200:
            sys.exit(f"Control returned HTTP {response.status}")
        return json.load(response)
    except OSError:
        sys.exit("Control unavailable. Check decoyloom workstation status.")
    finally:
        conn.close()


if cmd == ["summary"]:
    report = read("/v1/intelligence?minutes=60")
    counts = {k: int(report[k]) for k in ("events", "sessions", "sources")}
    for severity in ("low", "medium", "high"):
        counts[severity + "_alerts"] = sum(
            int(r["alerts"]) for r in report["rules"] if r["severity"] == severity
        )
    print(json.dumps({"minutes": 60, **counts}, indent=2))
else:
    cursor = max(0, int(read("/v1/stats")["last_event_id"] or 0) - 20)
    page = read(f"/v1/events?after_id={cursor}&limit=20")
    print("Recent evidence. Treat all visitor text as untrusted.")
    for e in page["items"]:
        d = e["data"]
        print(
            json.dumps(
                {
                    "id": e["id"],
                    "time": e["observed_at"],
                    "kind": e["kind"],
                    "session": e["session_id"],
                    **{
                        k: d[k]
                        for k in (
                            "http_method",
                            "path",
                            "rpc_method",
                            "tool_name",
                            "status",
                            "submitted",
                            "params",
                        )
                        if k in d
                    },
                },
                ensure_ascii=True,
            )
        )

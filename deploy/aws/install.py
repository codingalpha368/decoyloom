"""Install a verified release on a dedicated Linux VM. Default to loopback."""

import argparse
import ipaddress
import json
import os
import re
import secrets
import subprocess
from pathlib import Path

PRIVATE = tuple(
    ipaddress.ip_network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)


def network_settings(target, subnets):
    if target == "127.0.0.1" and not subnets:
        return target, ""
    ip = ipaddress.IPv4Address(target)
    nets = [ipaddress.IPv4Network(item) for item in subnets]
    if not any(ip in block for block in PRIVATE):
        raise ValueError("Target must be a private IPv4 address")
    if len(nets) != 2 or nets[0].overlaps(nets[1]):
        raise ValueError("Supply two distinct ALB subnet CIDRs")
    for net in nets:
        if (
            ip in net
            or not 20 <= net.prefixlen <= 27
            or not any(net.subnet_of(block) for block in PRIVATE)
        ):
            raise ValueError("Use dedicated private ALB subnets, /20 through /27")
    return str(ip), ",".join(map(str, nets))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", default="127.0.0.1")
    parser.add_argument("--alb-subnet", action="append", default=[])
    parser.add_argument("--id", required=True)
    parser.add_argument("--host", required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,125}[a-z0-9]", args.host):
        parser.error("Expected a DNS hostname")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", args.id):
        parser.error("Invalid sensor ID")
    ip, cidrs = network_settings(args.target, args.alb_subnet)
    if os.getuid() == 0 or os.getgid() == 0:
        parser.error("Run as a dedicated non-root service account")
    os.umask(0o077)
    manifest = json.loads(Path("release.json").read_text())
    tag = manifest["tag"]
    if not re.fullmatch(r"agent-honeypot:[a-f0-9]{40}", tag):
        parser.error("Unexpected release tag")
    subprocess.run(["docker", "load", "-i", "image.tar"], check=True)
    actual = subprocess.check_output(
        ["docker", "image", "inspect", tag, "--format", "{{.Id}}"], text=True
    ).strip()
    if actual != manifest["image_id"]:
        parser.error("Image ID mismatch")
    for directory in ("secrets", "data/control", "data/sensor"):
        Path(directory).mkdir(parents=True, exist_ok=True, mode=0o700)
    for name in ("ingest_token", "read_token", "admin_token", "ingress_token", "pseudonym_salt"):
        path = Path("secrets", name)
        if not path.exists():
            with path.open("x") as f:
                f.write(secrets.token_urlsafe(48) + "\n")
    env = {
        "APP_UID": os.getuid(),
        "APP_GID": os.getgid(),
        "TARGET_IP": ip,
        "ALB_SUBNETS": cidrs,
        "CLOUD_SENSOR_ID": args.id,
        "DECOY_HOST": args.host,
        "RELEASE_IMAGE": tag,
    }
    # Inherited Compose overrides must never decide who can reach the stack.
    process_env = {key: os.environ[key] for key in ("HOME", "PATH") if key in os.environ}
    compose = [
        "docker",
        "compose",
        "-p",
        "private-sensor",
        "--env-file",
        ".env",
        "-f",
        "compose.yaml",
        "-f",
        "compose.aws.yaml",
    ]
    Path(".env.next").write_text("".join(f"{k}={v}\n" for k, v in env.items()))
    Path(".env.next").replace(".env")
    subprocess.run([*compose, "config", "--quiet"], check=True, env=process_env)
    subprocess.run([*compose, "up", "--no-build", "--wait", "-d"], check=True, env=process_env)


if __name__ == "__main__":
    main()

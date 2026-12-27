"""Prepare separate offline role directories on a trusted Linux provisioning machine."""

import argparse
import ipaddress
import os
import re
import secrets
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def openssl(directory, *args):
    subprocess.run(["openssl", *args], cwd=directory, check=True, stdout=subprocess.DEVNULL)


def provision(output, receiver, public, sensor_id, image):
    if not any(
        receiver in ipaddress.ip_network(cidr)
        for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    ):
        raise ValueError("Receiver must be a private IPv4 address")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", sensor_id):
        raise ValueError("Invalid sensor id")
    if not re.fullmatch(r"agent-honeypot:[a-f0-9]{40}", image):
        raise ValueError("Use the commit-tagged release image")
    if ROOT in output.resolve().parents:
        raise ValueError("Keep role secrets outside the checkout")
    output.mkdir(mode=0o700)
    ingest = secrets.token_urlsafe(48)
    with tempfile.TemporaryDirectory(dir=output) as temp:
        issuer = Path(temp)
        openssl(
            issuer,
            "req",
            "-new",
            "-x509",
            "-noenc",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-days",
            "366",
            "-subj",
            "/CN=Single sensor link",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
            "ca.key",
            "-out",
            "ca.crt",
        )
        for role in ("control", "sensor"):
            folder = output / role
            link = folder / "secrets/link"
            link.mkdir(parents=True, mode=0o700)
            (folder / "data" / role).mkdir(parents=True, mode=0o700)
            config = folder / "deploy/split"
            config.mkdir(parents=True)
            server = role == "control"
            name = "receiver.private" if server else "sender.private"
            usage = "serverAuth" if server else "clientAuth"
            shutil.copyfile(issuer / "ca.crt", link / "ca.crt")
            openssl(
                issuer,
                "req",
                "-new",
                "-noenc",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-subj",
                f"/CN={name}",
                "-keyout",
                str(link.resolve() / "peer.key"),
                "-out",
                "peer.csr",
            )
            (issuer / "extensions").write_text(
                f"subjectAltName=DNS:{name}\nextendedKeyUsage={usage}\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
            )
            openssl(
                issuer,
                "x509",
                "-req",
                "-in",
                "peer.csr",
                "-CA",
                "ca.crt",
                "-CAkey",
                "ca.key",
                "-CAcreateserial",
                "-days",
                "90",
                "-extfile",
                "extensions",
                "-out",
                str(link.resolve() / "peer.crt"),
            )
            (folder / "secrets/ingest_token").write_text(ingest + "\n")
            names = (
                ("read_token", "admin_token", "pseudonym_salt") if server else ("ingress_token",)
            )
            for key in names:
                (folder / "secrets" / key).write_text(secrets.token_urlsafe(48) + "\n")
            for file in ("compose.yaml", f"compose.{role}.yaml"):
                shutil.copyfile(ROOT / file, folder / file)
            for file in ("post.conf", "relay.yaml", "receiver.conf" if server else "sender.conf"):
                shutil.copyfile(ROOT / "deploy/split" / file, config / file)
            (folder / ".env").write_text(
                f"COMPOSE_FILE=compose.{role}.yaml\nRELEASE_IMAGE={image}\nRECEIVER_IP={receiver}\n"
                f"APP_UID={os.getuid()}\nAPP_GID={os.getgid()}\n"
                + ("" if server else f"PUBLIC_IP={public}\nCLOUD_SENSOR_ID={sensor_id}\n")
            )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--receiver", type=ipaddress.IPv4Address, required=True)
    parser.add_argument("--public-ip", type=ipaddress.IPv4Address, required=True)
    parser.add_argument("--id", required=True)
    parser.add_argument("--image", required=True)
    args = parser.parse_args()
    if not os.getuid() or not os.getgid():
        parser.error("Use a non-root account")
    os.umask(0o077)
    provision(args.out, args.receiver, args.public_ip, args.id, args.image)


if __name__ == "__main__":
    main()

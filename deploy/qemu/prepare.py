"""Prepare a new, private KVM guest from an already verified Ubuntu cloud image."""

import argparse
import hashlib
import json
import os
import subprocess
from pathlib import Path

import pycdlib


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--vm-dir", type=Path, required=True)
    parser.add_argument("--lan-ip", required=True)
    args = parser.parse_args()
    base = args.vm_dir.resolve()
    private = base / "private"
    private.mkdir(parents=True, mode=0o700, exist_ok=True)
    image = base / "artifacts/ubuntu-24.04-server-cloudimg-amd64.img"
    expected = None
    for line in (base / "artifacts/SHA256SUMS").read_text().splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("*") == image.name:
            expected = parts[0]
    if not expected or hashlib.file_digest(image.open("rb"), "sha256").hexdigest() != expected:
        raise RuntimeError("Cloud image checksum mismatch")
    disk = base / "guest.qcow2"
    if disk.exists():
        raise RuntimeError("Guest disk already exists; refusing to replace it")
    key = private / "id_ed25519"
    if not key.exists():
        subprocess.run(
            [
                "ssh-keygen",
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                "agent-honeypot-vm",
                "-f",
                str(key),
            ],
            check=True,
        )
    public_key = key.with_suffix(".pub").read_text().strip()
    user_data = f"""#cloud-config
hostname: agent-honeypot
manage_etc_hosts: true
ssh_pwauth: false
disable_root: true
users:
  - name: honeypot
    groups: [sudo]
    shell: /bin/bash
    lock_passwd: true
    sudo: ['ALL=(ALL) NOPASSWD:ALL']
    ssh_authorized_keys:
      - {public_key}
package_update: true
package_upgrade: true
packages:
  - docker.io
  - docker-compose-v2
  - python3-venv
  - ca-certificates
runcmd:
  - [systemctl, enable, --now, docker]
  - [usermod, -aG, docker, honeypot]
"""
    (private / "user-data").write_text(user_data)
    (private / "meta-data").write_text(
        "instance-id: agent-honeypot-v1\nlocal-hostname: agent-honeypot\n"
    )
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, joliet=3, rock_ridge="1.09", vol_ident="cidata")
    for filename, iso_name in (("user-data", "USERDATA"), ("meta-data", "METADATA")):
        iso.add_file(
            str(private / filename),
            iso_path=f"/{iso_name}.;1",
            rr_name=filename,
            joliet_path="/" + filename,
        )
    iso.write(str(private / "seed.iso"))
    iso.close()
    for name in ("user-data", "meta-data", "seed.iso"):
        (private / name).chmod(0o600)
    image.chmod(0o444)
    subprocess.run(
        ["qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", str(image), str(disk), "24G"],
        check=True,
    )
    disk.chmod(0o600)
    config = {
        "lan_ip": args.lan_ip,
        "guest_ip": "10.77.0.2",
        "gateway": "10.77.0.1",
        "ssh_port": 2228,
        "local_decoy_port": 18080,
        "local_control_port": 18081,
        "ram_mib": 3072,
        "vcpus": 2,
        "base_image_sha256": expected,
    }
    (private / "config.json").write_text(json.dumps(config, indent=2) + "\n")
    (private / "config.json").chmod(0o600)
    print("Prepared new guest disk, cloud-init seed and private SSH key.")


if __name__ == "__main__":
    os.umask(0o077)
    main()

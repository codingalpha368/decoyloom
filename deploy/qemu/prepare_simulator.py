"""Prepare a separate simulator guest using the verified honeypot base image."""

import argparse
import hashlib
import json
import os
import subprocess
from pathlib import Path

import pycdlib


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--honeypot-dir", type=Path, required=True)
    parser.add_argument("--vm-dir", type=Path, required=True)
    args = parser.parse_args()
    base = args.vm_dir.resolve()
    parent = args.honeypot_dir.resolve()
    private = base / "private"
    private.mkdir(parents=True, mode=0o700, exist_ok=True)
    (base / "artifacts").mkdir(mode=0o700, exist_ok=True)
    image = parent / "artifacts/ubuntu-24.04-server-cloudimg-amd64.img"
    expected = json.loads((parent / "private/config.json").read_text())["base_image_sha256"]
    if hashlib.file_digest(image.open("rb"), "sha256").hexdigest() != expected:
        raise RuntimeError("Verified base image checksum mismatch")
    disk = base / "guest.qcow2"
    if disk.exists():
        raise RuntimeError("Simulator disk already exists; refusing to replace it")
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
                "lab-simulator-vm",
                "-f",
                str(key),
            ],
            check=True,
        )
    public_key = key.with_suffix(".pub").read_text().strip()
    user_data = f"""#cloud-config
hostname: lab-simulator
manage_etc_hosts: true
ssh_pwauth: false
disable_root: true
users:
  - name: simulator
    groups: [sudo]
    shell: /bin/bash
    lock_passwd: true
    sudo: ['ALL=(ALL) NOPASSWD:ALL']
    ssh_authorized_keys:
      - {public_key}
package_update: true
packages:
  - python3-venv
  - ca-certificates
  - libglib2.0-0t64
  - libgcrypt20
  - libcap2
  - libnss3
"""
    network = """version: 2
ethernets:
  management:
    match:
      macaddress: "52:54:00:73:65:21"
    set-name: management
    dhcp4: true
    dhcp6: false
  lab:
    match:
      macaddress: "52:54:00:73:65:22"
    set-name: lab
    addresses: [10.88.0.3/24]
    dhcp4: false
    dhcp6: false
"""
    content = {
        "user-data": user_data,
        "meta-data": "instance-id: lab-simulator-v1\nlocal-hostname: lab-simulator\n",
        "network-config": network,
    }
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, joliet=3, rock_ridge="1.09", vol_ident="cidata")
    for i, (name, value) in enumerate(content.items()):
        path = private / name
        path.write_text(value)
        path.chmod(0o600)
        iso.add_file(str(path), iso_path=f"/CONFIG{i}.;1", rr_name=name, joliet_path="/" + name)
    iso.write(str(private / "seed.iso"))
    iso.close()
    subprocess.run(
        [
            "qemu-img",
            "create",
            "-f",
            "qcow2",
            "-F",
            "qcow2",
            "-b",
            str(image),
            str(disk),
            "24G",
        ],
        check=True,
    )
    disk.chmod(0o600)
    config = {
        "ssh_port": 2229,
        "ram_mib": 3072,
        "vcpus": 2,
        "lab_port": 19090,
        "passthrough_binary": str(parent / "tools/usr/bin/passt"),
        "base_image": str(image),
        "base_image_sha256": expected,
    }
    (private / "config.json").write_text(json.dumps(config, indent=2) + "\n")
    print("Prepared the separate AI simulator guest.")


if __name__ == "__main__":
    os.umask(0o077)
    main()

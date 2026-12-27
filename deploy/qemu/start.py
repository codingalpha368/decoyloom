"""Start only this deployment's unprivileged passt and KVM processes."""

import argparse
import json
import os
import subprocess
import time
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--vm-dir", type=Path, required=True)
    args = parser.parse_args()
    base = args.vm_dir.resolve()
    private = base / "private"
    config = json.loads((private / "config.json").read_text())
    pidfile = private / "qemu.pid"
    if pidfile.exists():
        pid = int(pidfile.read_text())
        cmdline = Path(f"/proc/{pid}/cmdline")
        if cmdline.exists():
            if str(base / "guest.qcow2").encode() not in cmdline.read_bytes():
                raise RuntimeError("PID file belongs to a different process")
            print("Honeypot VM is already running.")
            return
    sock = private / "passt.sock"
    sock.unlink(missing_ok=True)
    command = [
        str(base / "tools/usr/bin/passt"),
        "--foreground",
        "--one-off",
        "--ipv4-only",
        "--socket",
        str(sock),
        "--pid",
        str(private / "passt.pid"),
        "--address",
        config["guest_ip"],
        "--gateway",
        config["gateway"],
        "--netmask",
        "24",
        "--dns",
        "10.77.0.53",
        "--dns-forward",
        "10.77.0.53",
        "--dns-host",
        "127.0.0.53",
        "--no-map-gw",
        "--mtu",
        "1500",
        "--tcp-ports",
        f"127.0.0.1/{config['ssh_port']}:22",
        "--tcp-ports",
        f"127.0.0.1/{config['local_decoy_port']}:8080",
        "--tcp-ports",
        f"{config['lan_ip']}/8080:8080",
    ]
    with (base / "artifacts/passt.log").open("a") as log:
        proxy = subprocess.Popen(
            command, stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True
        )
    for _ in range(50):
        if sock.exists():
            break
        if proxy.poll() is not None:
            raise RuntimeError("Network backend failed; inspect artifacts/passt.log")
        time.sleep(0.1)
    else:
        raise RuntimeError("Network backend did not become ready")
    command = [
        "qemu-system-x86_64",
        "-name",
        "agent-honeypot",
        "-enable-kvm",
        "-cpu",
        "host",
        "-smp",
        str(config["vcpus"]),
        "-m",
        str(config["ram_mib"]),
        "-nodefaults",
        "-no-user-config",
        "-display",
        "none",
        "-drive",
        f"file={base / 'guest.qcow2'},if=virtio,format=qcow2",
        "-drive",
        f"file={private / 'seed.iso'},media=cdrom,readonly=on",
        "-netdev",
        f"stream,id=n0,server=off,addr.type=unix,addr.path={sock}",
        "-device",
        "virtio-net-pci,netdev=n0,mac=52:54:00:73:64:21",
        "-object",
        "rng-random,id=rng0,filename=/dev/urandom",
        "-device",
        "virtio-rng-pci,rng=rng0",
        "-serial",
        f"file:{base / 'artifacts/console.log'}",
        "-monitor",
        f"unix:{private / 'monitor.sock'},server=on,wait=off",
        "-sandbox",
        "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
        "-pidfile",
        str(pidfile),
    ]
    # Optional point-to-point Ethernet link used only by the two demo guests.
    if config.get("lab_listen_port"):
        command.extend(
            [
                "-netdev",
                f"socket,id=lab,listen=127.0.0.1:{config['lab_listen_port']}",
                "-device",
                "virtio-net-pci,netdev=lab,id=labnic,mac=52:54:00:73:64:22",
            ]
        )
    try:
        with (base / "artifacts/qemu.log").open("a") as log:
            guest = subprocess.Popen(
                command, stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True
            )
        time.sleep(1)
        if guest.poll() is not None:
            raise RuntimeError("Guest exited during startup; inspect artifacts/qemu.log")
    except (OSError, RuntimeError):
        proxy.terminate()
        raise
    print(
        "Started agent-honeypot VM. SSH is available on localhost port " + str(config["ssh_port"])
    )


if __name__ == "__main__":
    os.umask(0o077)
    main()

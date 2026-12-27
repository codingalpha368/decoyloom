"""Start the simulator with localhost-only management and a private lab link."""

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
        proc = Path(f"/proc/{int(pidfile.read_text())}/cmdline")
        if proc.exists():
            if str(base / "guest.qcow2").encode() not in proc.read_bytes():
                raise RuntimeError("PID belongs to another process")
            print("AI simulator VM is already running.")
            return
    sock = private / "passt.sock"
    sock.unlink(missing_ok=True)
    network = [
        config["passthrough_binary"],
        "--foreground",
        "--one-off",
        "--ipv4-only",
        "--socket",
        str(sock),
        "--pid",
        str(private / "passt.pid"),
        "--address",
        "10.78.0.2",
        "--gateway",
        "10.78.0.1",
        "--netmask",
        "24",
        "--dns",
        "10.78.0.53",
        "--dns-forward",
        "10.78.0.53",
        "--dns-host",
        "127.0.0.53",
        "--no-map-gw",
        "--mtu",
        "1500",
        "--tcp-ports",
        f"127.0.0.1/{config['ssh_port']}:22",
    ]
    with (base / "artifacts/passt.log").open("a") as log:
        proxy = subprocess.Popen(
            network, stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True
        )
    for _ in range(50):
        if sock.exists():
            break
        if proxy.poll() is not None:
            raise RuntimeError("Network backend failed")
        time.sleep(0.1)
    else:
        proxy.terminate()
        raise RuntimeError("Network backend did not become ready")
    command = [
        "qemu-system-x86_64",
        "-name",
        "lab-simulator",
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
        "virtio-net-pci,netdev=n0,mac=52:54:00:73:65:21",
        "-netdev",
        f"socket,id=lab,connect=127.0.0.1:{config['lab_port']}",
        "-device",
        "virtio-net-pci,netdev=lab,mac=52:54:00:73:65:22",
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
    try:
        with (base / "artifacts/qemu.log").open("a") as log:
            guest = subprocess.Popen(
                command, stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True
            )
        time.sleep(1)
        if guest.poll() is not None:
            raise RuntimeError("Simulator exited; inspect artifacts/qemu.log")
    except (OSError, RuntimeError):
        proxy.terminate()
        raise
    print(f"Started AI simulator; SSH is available on localhost port {config['ssh_port']}.")


if __name__ == "__main__":
    os.umask(0o077)
    main()

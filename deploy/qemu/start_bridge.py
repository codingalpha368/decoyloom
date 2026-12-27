"""Start one trusted-host XSIAM forwarding worker for a prepared deployment."""

import argparse
import os
import subprocess
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--vm-dir", type=Path, required=True)
    parser.add_argument("--cortex-env-file", type=Path, required=True)
    args = parser.parse_args()
    vm = args.vm_dir.resolve()
    private = vm / "private"
    state = private / "xsiam-bridge.db"
    pidfile = private / "xsiam-bridge.pid"
    if not state.exists():
        raise RuntimeError("Initialize the delivery ledger and its historical cursor first")
    if pidfile.exists():
        proc = Path(f"/proc/{int(pidfile.read_text())}/cmdline")
        if proc.exists():
            data = proc.read_bytes()
            if b"agent_honeypot.xsiam" not in data or str(state).encode() not in data:
                raise RuntimeError("PID belongs to another process")
            print("XSIAM bridge is already running.")
            return
    project = Path(__file__).resolve().parents[2]
    command = [
        str(project / ".venv/bin/python"),
        "-m",
        "agent_honeypot.xsiam",
        "--cortex-env-file",
        str(args.cortex_env_file.resolve()),
        "--read-token-file",
        str(private / "read_token"),
        "--state-file",
        str(state),
        "--deployment-id",
        (private / "demo-deployment-id").read_text().strip(),
        "--follow",
    ]
    with (vm / "artifacts/xsiam-bridge.log").open("a") as log:
        worker = subprocess.Popen(
            command, stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True
        )
    pidfile.write_text(str(worker.pid) + "\n")
    print(f"Started XSIAM bridge, PID {worker.pid}.")


if __name__ == "__main__":
    os.umask(0o077)
    main()

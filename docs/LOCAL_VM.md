# Dedicated local KVM deployment

This deployment runs the Docker stack inside a separate Ubuntu 24.04 guest on the
operator's Linux workstation. QEMU/KVM and the unprivileged passt backend provide
virtualization and explicit port forwarding. No production VM is reused and no
host directory is shared into the guest.

## Layout and access

Choose a private deployment directory outside the checkout and export it as
`VM_DIR`. The examples use `$HOME/.local/share/agent-honeypot/sensor-vm`.
That directory contains:

* `guest.qcow2`: writable 24 GiB sparse disk; keep its verified base image with it.
* `artifacts/`: signed image metadata, base image, application image and boot logs.
* `tools/`: locally extracted, signature-verified passt package.
* `private/`: cloud-init seed, VM-specific SSH key, pinned host key, read credential,
  PID/socket files and network configuration. Never publish or commit this folder.
* `ssh.sh`: SSH wrapper for the VM, with its dedicated key and known-hosts file.
* `mcp-control.json`: local management MCP configuration containing a credential
  **file path**, not a credential value.

The VM uses 2 vCPUs and 3 GiB RAM. Its private guest address is `10.77.0.2`.
The workstation's LAN address is recorded in `private/config.json`.

| Access | Workstation endpoint | Guest endpoint |
|---|---|---|
| SSH administration | `127.0.0.1:2228` | SSH port 22 |
| Local decoy test | `127.0.0.1:18080` | Decoy port 8080 |
| LAN decoy | Configured workstation LAN IP, port 8080 | Decoy port 8080 |
| Evidence API / management MCP | `127.0.0.1:18081` through SSH | `127.0.0.1:8081` |

The management API and SSH are not forwarded to the LAN. The only required host
firewall opening is TCP 8080 on the selected LAN interface, restricted to the
selected LAN subnet. An administrator must authenticate that host firewall change.
Opening a port does not verify connectivity from every Wi-Fi client or VLAN;
router/AP isolation can still prevent access.

## Check the deployment

```bash
export VM_DIR="${VM_DIR:-$HOME/.local/share/agent-honeypot/sensor-vm}"
"$VM_DIR/ssh.sh" 'cloud-init status'
"$VM_DIR/ssh.sh" 'cd agent-honeypot && sudo docker compose ps'
"$VM_DIR/ssh.sh" 'sudo systemctl status agent-honeypot-egress --no-pager'
```

From the project directory, verify the VM through its local forwarded ports:

```bash
export VM_DIR="${VM_DIR:-$HOME/.local/share/agent-honeypot/sensor-vm}"
SENSOR_URL=http://127.0.0.1:18080 \
CONTROL_URL=http://127.0.0.1:18081 \
READ_TOKEN_FILE="$VM_DIR/private/read_token" \
uv run python scripts/demo.py
```

This runs a known synthetic client. It is not evidence that an intruder was found.
The demo verifies that its own newly issued canary produces a new recorded reuse
event, rather than accepting an alert left over from an earlier run.

## Start, stop and restore the management tunnel

Start the prepared VM from the project directory:

```bash
export VM_DIR="${VM_DIR:-$HOME/.local/share/agent-honeypot/sensor-vm}"
uv run python deploy/qemu/start.py --vm-dir "$VM_DIR"
```

The VM process runs independently of the terminal. It does not automatically start
when the workstation boots. Once the guest has booted, restore the local management
tunnel if it is not already running:

```bash
"$VM_DIR/ssh.sh" -f -N \
  -o ExitOnForwardFailure=yes \
  -o ServerAliveInterval=30 -o ServerAliveCountMax=3 \
  -o ControlMaster=yes \
  -o ControlPath="$VM_DIR/private/ssh-control.sock" \
  -L 127.0.0.1:18081:127.0.0.1:8081
```

Shut down the guest cleanly:

```bash
"$VM_DIR/ssh.sh" 'sudo systemctl poweroff'
```

The guest's Docker daemon starts automatically, and the Compose services have
restart policies. Guest evidence and credentials survive a normal shutdown.
The workstation must stay awake for this local deployment to remain available.

A separate Cortex XDR-protected simulator now connects to the honeypot over a
private `10.88.0.0/24` point-to-point link. The existing LAN access remains available.
See [END_TO_END_DEMO.md](END_TO_END_DEMO.md) for the verified OpenAI agent workflow,
XSIAM issue forwarding, XDR evidence and replay instructions.

## Network containment and attribution

The sensor container has no external default route. A guest-specific firewall
policy additionally rejects new VM/container connections to private, link-local
and reserved destinations through the guest's external interface. Established
inbound replies, DHCP, the configured DNS forwarder, public HTTP/HTTPS and public
NTP are allowed. Internal Docker communication is unaffected.

`guest-egress.service` installs only the deployment's own chain and jumps, after
Docker starts. It does not flush unrelated firewall chains or change global
default policies. This protects against ordinary lateral connections; a fully
compromised guest administrator could change its own firewall. A dedicated
hypervisor network/VLAN remains the stronger production boundary.

The passt backend preserves non-loopback source addresses. The application ingress
then carries the peer to the sensor using its separate private ingress credential.
Verify this in retained events before attributing activity in a different routing
environment. Loopback management/test connections can appear under the guest
gateway address and should not be mistaken for an external device.

JEV inference is enabled in the deployed guest using the operator's existing
TypeSafe key. New defaults pin `jev-1.16.0`; the earlier live demonstration recorded
`jev-1.14.0`. The key is configured through the private `secrets/typesafe_api_key`
file inside the guest, not source code or the MCP client configuration. The
honeypot's ingestion, read, admin and ingress credentials are independently
generated inside the guest. Fresh installations still default to JEV being
disabled until explicitly configured. Each stored analysis keeps the model ID
that actually answered.

# Private cloud workloads

Run one Docker Compose stack per dedicated Linux x86-64 VM in a private
network. Use separate installations for environments with different trust,
retention or residency requirements. The same REST and MCP endpoints serve
workloads running on VMs, in containers or in managed compute environments
once an approved private path exists.

The supported packaging is the VM stack. The overlay has been exercised on
local Docker. Provider networking and workload connectivity require acceptance
in each environment. There is no managed Kubernetes deployment, public listener
or automatic cloud provisioning.

## Infrastructure mapping

| Provider | Compute and private network | Persistent block storage | Metadata review |
| --- | --- | --- | --- |
| AWS | EC2 in a private VPC subnet | Encrypted EBS | [EC2 metadata options](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-options.html) |
| Microsoft Azure | Virtual Machine in a private VNet subnet | Encrypted managed disk | [Azure IMDS](https://learn.microsoft.com/en-us/azure/virtual-machines/instance-metadata-service) |
| Google Cloud | Compute Engine VM in a private VPC subnet | Encrypted Persistent Disk | [Compute Engine metadata](https://cloud.google.com/compute/docs/metadata/overview) |

Give the VM no public IP. Keep production credentials and cloud API permissions
out of the stack. Restrict container access to instance metadata and internal
services through host and network policy. Verify these controls independently.
Compose does not configure cloud IAM, routes or firewalls.

Mount persistent storage under the project data directory before initialization.
Keep the sensor spool and control database on that disk. Never share a writable
SQLite store across replicas. Use a fresh credential set for each stack and
retain a stable, unique sensor ID across restarts. Track the ID, region,
environment, owner and retention policy in the deployment inventory.

## Configuration check

Use a maintained Docker Engine and a Compose release supporting
[complete attribute replacement](https://docs.docker.com/reference/compose-file/merge/#replace-value).
Review [Docker port publishing](https://docs.docker.com/engine/network/port-publishing/)
and verify host isolation before acceptance. From the project root, render
the configuration without starting services.

```bash
export CLOUD_SENSOR_ID=finance-test-east-01
docker compose -f compose.yaml -f compose.cloud.yaml config --quiet
```

Use both files in that order for every Compose operation. The overlay requires
an explicit ID of 1–80 characters, applies the private network rate and retention
defaults, clears proxy trust and disables Jev. It replaces inherited port lists.
Ingress listens on host loopback port 8080 and control on loopback port 8081.
The sensor publishes no port. Keep the internet overlay separate.

## Connecting workloads

Loopback permits local tests only. A remote workload needs a separately approved
private access path. A suitable design uses a private TLS gateway on the VM
with one fixed upstream at `http://127.0.0.1:8080`. Restrict access to approved
workload networks and allowlist the gateway hostname at ingress. Never route
the gateway to port 8081. Keep management access local or use an authenticated
administrative tunnel. No gateway is included or enabled by the overlay.

With proxy trust disabled, events record the immediate peer. Gateways, service
meshes and NAT can combine multiple workloads behind one address. Review the
[proxy trust contract](TLS_TERMINATION.md) before considering any change.
Correlate the sensor ID and event UID with authorized gateway logs and cloud
inventory. A session label cannot establish a workload identity.

## Acceptance criteria

- On a clean isolated VM, run the [local demo](../README.md#start-locally)
  using both Compose files and run `uv run python scripts/replay_lab.py`.
  Verify the configured sensor ID on the collected events.
- After private connectivity is authorized, test REST and MCP from an approved
  workload. Verify an unrelated workload cannot reach the decoy and neither
  workload can reach control. Record the observed source address.
- Check persistence after a VM restart and rehearse
  [recovery](EXTERNAL_SENSOR.md#capacity-and-recovery) with synthetic data.
  Confirm the SIEM distinguishes events from different installations.

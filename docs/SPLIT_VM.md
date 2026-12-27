# Two-VM deployment without an owned domain

This is an alternative to [AWS](AWS.md) for a private pilot on two dedicated
Linux x86-64 VMs. Helsinki is the proposed location. The examples use
documentation addresses. Provisioning, public access and spending require
separate approval. The local acceptance test simulates the private link using
Docker. It cannot certify the provider firewall, public certificate renewal,
placement, availability or the workload's actual capacity.

## Network and access

| Host | Listener | Allowed source |
| --- | --- | --- |
| Sensor | TCP 80 | ACME HTTP challenge path only |
| Sensor | TCP 443 | Approved pilot address, then visitors after review |
| Sensor | TCP 8080 | Loopback reverse proxy only |
| Management | TCP 9443 | Sensor private IP only, mutual TLS and ingestion token |
| Management | TCP 8081 | Loopback owner tunnel only |
| Both | Administration | Owner VPN with individual keys, no public SSH |

Use a dedicated [private network](https://upcloud.com/docs/products/networking/sdn-private-networks/)
between the machines with no route to business workloads. The VMs provide
logical isolation. Ask the provider for separate placement if required.
Start with two vCPUs, 4 GiB RAM and 30 GB encrypted storage per VM.
Review [server](https://upcloud.com/products/cloud-servers/) and
[backup](https://upcloud.com/docs/guides/taking-backups/) costs before
ordering. Provider snapshots may include credentials and extend retention.
Restrict backup access and enforce a deletion schedule.

Use provider and host firewalls, including Docker forwarding rules. Default
deny both IP families. Permit the sensor's delivery container to reach only
the receiver address on TCP 9443. Block access to provider metadata,
internal networks and unrelated hosts. Restrict host egress to reviewed
updates, DNS, time sync and certificate renewal. Keep the two sensor
networks internal. Disable unused interfaces. Verify the policy from both
an approved source and an independent external test client. Internal Docker
networks do not replace host isolation.

Set up an owner-only [WireGuard](https://www.wireguard.com/quickstart/)
path before enabling public access. Limit allowed peer routes to individual
management addresses. Do not route the sensor through the owner VPN or
permit forwarding between the VPN and sensor subnet. Use provider MFA,
encrypted disks, monitored updates and a tested recovery channel.

## Local acceptance

From a clean checkout on a non-root Linux Docker host with uv, Python 3.11+,
OpenSSL 3 and Compose supporting merge overrides, run these commands. The
test requires free loopback ports 8080 and 8081 and unused private networks
10.77.0.0/24 and 172.30.70.0/24.

```bash
uv sync --frozen
uv run pytest -q
docker build --platform linux/amd64 -t "agent-honeypot:$(git rev-parse HEAD)" .
deploy/split/test-link.sh
```

The test creates disposable credentials. It verifies certificate enforcement,
the restricted POST route, token separation, the decoy tools, read-only
owner MCP, canary correlation and delivery after an interruption. Only the
local test uses a shared Docker network in place of two hosts.

## Prepare the roles

Build from a reviewed commit on a trusted Linux provisioning machine. Use
a restricted, encrypted directory outside the checkout. Use the same
non-root numeric account and group IDs for both service accounts and the
provisioning account. A Docker administrator has privileged access.
Replace the addresses with the approved public sensor IPv4 and management
private address. Keep the latter static.

```bash
umask 077
IMAGE="agent-honeypot:$(git rev-parse HEAD)"
docker build --platform linux/amd64 -t "$IMAGE" .
python3 deploy/split/prepare.py --out "$HOME/nq-pair" --id north-quay-hel-01 \
  --public-ip 192.0.2.44 --receiver 10.77.0.2 --image "$IMAGE"
docker save -o "$HOME/nq-image.tar" "$IMAGE"
sha256sum "$HOME/nq-image.tar"
```

Scan and sign the image archive. Verify its signature, digest and provenance
at each destination. Preload the pinned Nginx image from
`deploy/split/relay.yaml` on both hosts. Transfer each role directory
including its hidden .env over a trusted encrypted channel to its own host.
Transfer only `nq-pair/sensor` to the sensor and `nq-pair/control` to management.
Never place the combined directory or management credentials on the sensor.
The provisioning directory contains both roles' secrets. Remove temporary
copies after secure distribution. The short-lived signing key is discarded
during preparation. The two leaf certificates expire after 90 days.

On each host load the verified application archive. From the corresponding
role directory, start management first, then the sensor. Use a clean service
account environment with no inherited Compose or application overrides.
The role .env selects its Compose file. Inspect the resolved ports and host
addresses before starting. Never start the base Compose file alone.

```bash
docker load -i /secure/path/nq-image.tar
docker compose config --services
docker compose config
docker compose up -d --no-build --wait
docker compose ps
```

Management should show only control and receiver. The sensor should show
only ingress, sensor and sender. Verify receiver listens on the private IP
and that only the owner can reach control through the tunnel. Keep Jev off.

## Public IP certificate and edge

Use a maintained host Nginx installation on the sensor with no default
sites or unrelated virtual hosts. Confirm the Docker gateway 172.30.70.1
is the actual loopback proxy peer before trusting source addresses. The
proxy replaces forwarded addresses and drops cookies and authorization.
Never trust arbitrary forwarded chains.

1. Install `deploy/split/challenge.conf` in the Nginx HTTP context and
   prepare /var/www/acme for ACME challenges. Test the configuration.
   Open only the challenge listener after authorization.
2. Follow the [Certbot IP certificate instructions](https://letsencrypt.org/2026/03/11/shorter-certs-certbot)
   with Certbot 5.4 or newer. Verify staging issuance before production.
   The production command below assumes a stable public IPv4 address.
3. Install `nq-access.inc` at /etc/nginx/nq-access.inc and `edge.conf` in
   the HTTP context. The supplied include denies all visitor access. Test
   Nginx before reloading. Add only the pilot's single approved source
   above the deny line. Confirm unrelated clients receive no access.
4. IP certificates last about six days. Enable automatic renewal, verify
   the renewal timer and test a successful deploy hook that runs
   `nginx -t && systemctl reload nginx`. Alert independently if fewer than
   two days remain. Confirm an actual renewal before opening broadly.

```bash
certbot certonly --preferred-profile shortlived --webroot \
  --webroot-path /var/www/acme --ip-address "$PUBLIC_IP" --cert-name nq-sensor
nginx -t
certbot renew --dry-run
```

The intended visitor address is `https://<public-ip>/mcp`. Test the target
clients against the trusted IP certificate. Keep the public gate closed if
a client requires a DNS name or if certificate automation fails. Confirm
public access is limited to the synthetic workspace and its five tools.

## Owner access and operations

Use a dedicated restricted SSH forwarding account on the management VPN
address. Allow local forwarding only to 127.0.0.1:8081. Disable shell,
agent forwarding, X11 and remote forwards for that account. Pin the host
key using a separate trusted channel.

```bash
ssh -N -o ExitOnForwardFailure=yes -o StrictHostKeyChecking=yes \
  -L 127.0.0.1:18081:127.0.0.1:8081 sensor-reader@MANAGEMENT_VPN_IP
```

Transfer only the management read token to the owner workstation using a
secret manager. Follow the [owner UI and MCP instructions](AWS.md#4-connect-your-ui-or-coding-assistant)
starting at the local client configuration. The workstation port is 18081.
Never send a management credential to the public IP. Treat all observed
content as untrusted evidence. A compromised sensor could fabricate events.

Monitor disk space, errors, backlog, delivery lag, dead letters, TLS expiry,
firewall changes and owner access. Rehearse restoring the evidence database
on an isolated machine. Before day 60, schedule a paired link rotation.
Prepare a fresh pair in a new directory, stop public ingress, drain the
outbox and replace only the link directories and shared ingestion token
on the respective hosts. Preserve the existing data, read/admin tokens,
ingress token and pseudonym salt. Recreate both stacks, verify delivery
and verify the previous certificate and token are rejected. For suspected
compromise, immediately close visitor access, isolate the sensor, preserve
evidence and invalidate the link before rebuilding it.

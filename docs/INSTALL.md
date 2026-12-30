# Guided installation

Use one dedicated Linux VM per stack with Python 3.12+, a local Docker Engine
and Compose v2 with `up --wait`. Run as a non-root user with local Docker
access. Reserve loopback ports 8080 and 8081. The installer uses a Unix
socket and ignores shell overrides for Docker and Compose. Install from a
reviewed checkout or a verified release archive in a private directory.

```sh
./install.sh
```

From a checkout with uv, `uv run --frozen decoyloom install` invokes the same
wizard. Replace `install` with `status`, `doctor`, `repair`, `configure`, `upgrade`,
`start`, `stop`, `forward`, `chatgpt-status` or `chatgpt-logout`.
The [workstation](WORKSTATION.md) is a separate installation mode.

Press Enter to accept each default and type **y** at the final confirmation.
The default workspace is North Quay. Both the investigator and planner run
local rules. Cloud models and external forwarding are optional. Startup waits
for health checks on all three services. Allow time for the first image build.

Choose a workspace template and enter a fictional **public organization name**.
For example, enter `Cedar Bay` with the North Quay template to present
`Cedar Bay Workspace`. The template supplies the industry, service suffix and
canary formats. The name appears in REST, MCP, synthetic records and project
links. Use up to 40 ASCII letters or digits with single spaces or hyphens
between words, starting with a letter. Avoid real organizations or secrets.

Press Enter during `./install.sh configure` to keep the current template and
name. Review the other settings again before confirming. Manual Compose
installations can set `DECOY_ORG_NAME=Cedar Bay` in their private `.env`.
Renaming changes public project identifiers. Existing evidence retains its
original identifiers.

The wizard creates a separate Compose project and a private `installation/`
directory. It does not import a manual install, change firewall rules, expose
a LAN service or manage another stack. Do not mix wizard commands with bare
`docker compose` commands. A failed build after configuration can be retried
with `./install.sh upgrade`.

## Verify the installation

Open http://127.0.0.1:8080/ on the host. A device exercise needs only Python.

```sh
./install.sh status
python3 scripts/device_exercise.py --local
```

For a complete local canary and management check, install uv and run the
following with the local defaults. The demo writes synthetic events to your
store. Enabled cloud workers may process these events.

```sh
READ_TOKEN_FILE=installation/secrets/read_token uv run --frozen python scripts/demo.py
```

Look for `canary_alert` and `new_canary_evidence` set to true. Use
`http://127.0.0.1:8081/mcp` and the read token as a bearer credential
only in a trusted management client. Never send it to the decoy.

## Optional services

* Select OpenAI or Claude to choose an explicit structured output model,
  hourly call budget and hidden key. Advisor planning shares that budget.
  Jev is a separate choice with a dedicated key, pseudonymized visitor IPs
  and model jev-1.16.0. Enabling cloud analysis permits outbound processing
  from control. The wizard does not test keys with a paid request.
* Choose XSIAM HTTPS, generic bearer HTTPS or TLS syslog. Enter only a fixed
  destination and supply tokens at the hidden prompt. System trust roots
  apply. Choose whether to include individual redacted events and all alert
  levels. Otherwise only high and critical alerts are forwarded.
* Run `./install.sh forward` with uv installed. Check the destination before
  confirming. The first run includes retained records from the beginning,
  then follows new records. Later runs resume from saved cursors. Keep one
  foreground process per receiver and stop with Ctrl+C before reconfiguration.
  Each transport has a pinned destination. For additional named receivers
  or private CAs, see the repository guide in docs/CEF_RECEIVERS.md.

## Maintenance

| Command | Effect |
|---|---|
| `./install.sh doctor` | Check services, credentials, configuration, databases, delivery and investigator backlog. |
| `./install.sh repair` | Restore the saved wizard environment and recreate services after confirmation. |
| `./install.sh configure` | Repeat all selections and re-enter enabled provider keys. Recreate services. |
| `./install.sh stop` | Stop services while preserving evidence and keys. |
| `./install.sh start` | Start using the installed image. |
| `./install.sh upgrade` | Build or load the release in this directory and wait for health. |

### Backup and upgrade

Stop forwarding and services before backing up. Write to private encrypted
storage outside the checkout. Exclude the owner OAuth directory from every
transferable backup. For example, with an encrypted volume already mounted
and a new destination file, run

```sh
umask 077
./install.sh stop
tar --exclude='installation/secrets/chatgpt' -czf /mnt/encrypted/decoyloom-backup.tar.gz installation
```

The archive still contains service keys and evidence. Keep it private.
Restore into an empty directory with the matching release and reauthorize
ChatGPT on the destination. Never reuse another installation's grant.

Update to a reviewed commit or copy the complete new bundle over the old
release files, preserving `installation/`. Never mix a bundle image with a
source checkout. Run `./install.sh upgrade`. The wizard retains the previous
Docker image and service definitions during activation. On a build or health
failure it attempts to restore them and restart a previously running stack.
A stopped stack remains stopped after failure. Successful upgrades start the
services. Recovery does not undo database writes, external deliveries or
schema migrations. Power loss or failed recovery may require restoring the
matching release and encrypted backup. Keep old receiver and advisor files
private and revoke retired credentials.

## Create offline media

On a connected build machine of the target architecture, run
`./scripts/package_installer.sh` from the repository. It packages selected
files from Git HEAD and a Docker image under dist/. Transfer the archive
and verify its digest against a trusted copy from the builder.

```sh
sha256sum -c decoyloom-*.tar.gz.sha256
tar -xzf decoyloom-*.tar.gz
cd decoyloom
./install.sh
```

Use one archive in an empty directory. Checksums alone do not authenticate
the publisher. Offline media covers the three services and standard-library
device exercise. Docker, Compose and host Python must already be installed.
The uv demo and optional forwarder require a populated dependency cache or
network access. Cloud analysis requires connectivity.

## Automatic troubleshooting and recovery

The standard Compose services supervise their own application processes.
After an unexpected exit, the affected service starts a replacement. A
loopback health probe starts after five seconds, then repeats about every
five seconds with a two-second timeout. After a failure the next probe
starts two seconds after the previous one finishes. After three consecutive failed probes,
the supervisor requests a graceful stop, allows six seconds for shutdown,
then terminates a stuck child before starting another. Docker's restart policy covers unexpected container exits. Both
`docker kill` and an explicit stop may leave the container stopped.
Use `./install.sh start` to resume a stopped wizard stack. Guardian is opt-in. The wizard stop command pauses Guardian before stopping services.

Delivery, investigator, architect and Jev tasks restart independently if
their loops unexpectedly exit. Retries back off from two seconds to a
maximum of five minutes. Five minutes of stable operation resets the delay.
An isolated request error or provider outage does not trigger a stack reset.
In-memory MCP sessions may need to reconnect after a service restart.
A queued event that has not reached persistent storage may be lost.

### Guardian host timer

For a single wizard installation on Linux, `./install.sh guardian` performs
one check. Run `./install.sh start` first to record the verified image ID and
configuration hashes. Review the installed Compose files first. The snapshot
detects drift and assumes a trusted local operator and Docker daemon.

To opt in to continuous checks, use the supplied systemd user units. The example
expects a checkout at `~/decoyloom`. Adjust both paths in the copied service
before enabling the timer if your installation lives elsewhere.

```sh
mkdir -p ~/.config/systemd/user
cp deploy/systemd/decoyloom-guardian.* ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now decoyloom-guardian.timer
journalctl --user -u decoyloom-guardian.service -n 30
```

The timer runs while your user manager is active. It checks about 30 seconds
after the last run finishes. A raw Docker stop is treated as an outage.
Guardian starts stopped or missing services from the local image and restarts
unhealthy ones. It skips paused and starting stacks. It refuses image or
configuration drift, unsafe internal credentials and low disk space. Three
interventions in 15 minutes exhaust the rolling budget. Inspect doctor and
the journal before intervening. Local CEF lines describe recovery attempts
and outcomes. No collector is contacted by Guardian itself.

Run `./install.sh maintenance` before manual Docker work or use
`./install.sh stop` to pause Guardian and stop all services. Resume with
`./install.sh start`. To remove automatic checks run
`systemctl --user disable --now decoyloom-guardian.timer` and let an active
check finish. Custom Compose projects need their own service definitions
and checks. Never point these units at an unrelated deployment.

After Compose reports healthy, activation waits up to 35 seconds for a
new, successful heartbeat from the expected sensor with queue capacity.
Recovery time includes service startup and this verification period.
The sensor reuses HTTP connections and waits 50 ms between successful full
batches with more queued events. Idle and unsuccessful passes wait one second.

### Disposable self-test

Run `./install.sh self-test` with Docker Compose and uv. The test builds
a temporary image, uses a separate project, temporary credentials and random
loopback ports, and removes its stack afterwards. Dependency downloads may
require internet access. It runs the demo, replay, canary and file checks,
pauses its own sensor, and verifies stale delivery and recovery. No provider
keys, production evidence or external collectors are used. Allow several
minutes. Use doctor to check the actual wizard installation.

### Health and recovery commands

Run `./install.sh doctor` from the wizard checkout. Zero means all local checks
passed. Any failure returns nonzero. The command checks Docker state, a fresh
HTTP request inside each container, available disk space, internal credential
ownership and permissions, the running sensor ID and both SQLite write locks.
It also flags a missing or degraded heartbeat, a heartbeat older than 45 seconds,
pending delivery, quarantine, and enabled investigator
jobs pending over five minutes. A temporary backlog can clear on its own.
Historical overflow generates a warning without permanently failing doctor. Review history before considering any cleanup. No test event is submitted.

`./install.sh doctor --cef` prints one fixed CEF record to stdout and sends
human diagnostics to stderr. It never contacts a collector. The authenticated
`GET /v1/intelligence` and management MCP `get_intelligence` include an
`operations` section with investigator backlog and the last 32 control worker
retries since process startup. This history resets when control restarts.

After successful activation, the wizard saves a private
`installation/.last-good.env`. Older wizard installations establish this
snapshot at the next successful start or upgrade. Direct edits are blocked
before subsequent wizard starts, upgrades and configuration changes.
Raw Docker commands bypass these checks. Use `./install.sh configure` to
change settings. Set a new sensor ID with
`./install.sh configure --sensor-id lab-east` and confirm the identity change.
Review all settings again. Existing evidence keeps its old IDs.

If settings drift, run `./install.sh repair` after reviewing the cause. It
requires confirmation, restores the saved environment and recreates all
three services, including intentionally stopped ones. Missing or unsafe
internal credentials require manual restoration from a trusted private backup.
Repair never rotates credentials. Failed wizard reconfiguration attempts
to restore the previous settings, provider key files and Compose definitions.
OAuth grants, external actions and database writes cannot be rolled back.
Failed Compose startup retries once for a recovering dependency.

For process exit codes and retry timing, inspect only the recovery records
from the installation directory's parent on the private host.

```sh
docker compose -p decoyloom-local -f installation/compose.yaml logs --no-log-prefix --tail 200 | grep '^recovery '
```

A negative exit code indicates a signal. For repeated exits check memory
limits, credential mounts and application configuration. A healthy HTTP
listener alone cannot certify SIEM delivery, cloud availability or database
integrity. The supervisor never removes evidence, rotates keys, changes
firewalls, sends diagnostics externally or overrides a deliberate stop.
External forwarders and the standalone VLAN listener have separate lifecycles.

## Continue with ChatGPT (preview)

For an eligible owner on a local Linux desktop, select **Continue with ChatGPT**
in the investigator menu. This uses the [ChatGPT plan usage preview](https://developers.openai.com/siwc/token-sharing-open-source/)
without a developer API key. Availability depends on OpenAI granting plan
access to this app, account and workspace. Private clients can have restricted
eligibility. Review your plan and organizational policies for automatic
workloads before authorizing. This integration uses the Responses API and can
consume plan allowance or credits. [Manage usage](https://chatgpt.com/settings/usage).

Install uv and use a private terminal with a browser on the same host. Review
the hourly call limit, choose local or advisor planning and confirm the wizard.
Sign in through the system browser. The temporary callback listens on a random
127.0.0.1 port for up to five minutes. Approve only the intended agent, then
choose a model from the account catalog that supports structured responses.
Login never reads another application's credentials. Do not copy tokens or
callback URLs into chat.

For an existing wizard installation, upgrade the image first, then use
`./install.sh configure`. Re-enter other enabled options. To inspect the saved
authorization or sign out, use

```sh
./install.sh chatgpt-status
./install.sh chatgpt-logout
```

Status is local and does not check the account remotely. Sign-out attempts
revocation, removes the tokens locally and retains the host and registration
mapping. Verify revocation in ChatGPT settings if the remote request fails.
Sign out before switching providers or retiring the host. A wizard install
uses one registration. Reauthorization must match its original account.
Requests already in flight may finish.

Only control mounts the dedicated `installation/secrets/chatgpt/` directory.
The host CLI and control need the same UID. Tokens are local plaintext
protected by directory and file permissions (0700 and 0600). Use encrypted
storage. Exclude these credentials from transferable backups and images.
Never reuse the state across installations. Refresh is serialized and occurs
near expiration when a decision is needed. A missing, locked or invalid grant,
a rejected model, a usage limit or an incomplete stream leaves the local
decision in place. HTTP 400, 401, 403 and 429 responses from inference pause
further plan requests. A completed HTTP stream that fails with a documented
plan, quota or usage-limit error, including
`subscription_sharing_usage_limit_exceeded`, pauses the same way. Temporary
availability errors such as HTTP 503 keep the saved grant and retry later.
`chatgpt-status` reports the pause reason without printing tokens. Check
status and resolve the indicated issue before reauthorizing via configure.
Sign-in failures report the category, such as a missing private terminal,
file permissions, declined authorization or token rejection, and never print
authorization codes or tokens. There is no automatic switch to API billing.

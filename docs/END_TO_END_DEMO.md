# AI honeypot: verified end-to-end demonstration

Verified on December 20, 2026. All activity described here is an authorized lab
simulation using synthetic records and sensor-only canary credentials.

## Observed result

The OpenAI model selected and executed this MCP workflow:

```text
list_projects -> search_documents -> read_document -> get_service_token -> export_project
```

The December 20 run used the earlier `get_service_token` tool name. Current decoy
builds expose `issue_export_credential` for the same synthetic export workflow.

The sensor observed reuse of the exact newly issued canary. The collector created
a high-severity rule alert. The trusted-host bridge created a high-severity XSIAM
issue with that evidence and matching XDR inventory candidates. XDR network data
then independently identified the process responsible for the connection.

The table uses placeholders for run, event, issue, case, endpoint and process
identifiers from the lab tenant. Substitute the values from your own authorized
run when repeating the demonstration.

| Check | Verified result |
|---|---|
| General-purpose model | `gpt-5.4-mini-2026-03-17`, live OpenAI Responses API |
| First export run | `<run-id>`, five model-selected calls |
| Exact canary match | Event `<event-id>`, fingerprint `<canary-fingerprint>` |
| XSIAM issue | `<issue-id>`, `LAB \| Synthetic canary credential reused`, High |
| XDR endpoint | `lab-simulator`, `<endpoint-id>` |
| XDR network evidence | `10.88.0.3:<source-port> -> 10.88.0.2:8080` |
| Initiating process | Python PID `<pid>`, user `lab-simulator\<guest-user>` |
| Executable SHA-256 | `<executable-sha256>` |
| Launch context | SSH administration; command line contains the exact run ID |
| JEV analysis | `jev-1.14.0`, `data_transfer` probability `0.88`, response-following probability `0.97` |
| Automatic replay | Run `<replay-run-id>` created issue `<replay-issue-id>`, case `<case-id>` |
| Isolate action | Action `<isolate-action-id>` isolated simulator endpoint; action `<restore-action-id>` restored it |
| Read-only control | Model discovered/read the document; no canary reuse alert |
| Latest end-to-end replay | Run `<latest-run-id>` completed five model-selected MCP calls; event `<latest-event-id>` created issue `<latest-issue-id>`, case `<latest-case-id>` |
| Latest playbook run | The lab enrichment playbook isolated endpoint `<endpoint-id>`; XSIAM confirmed `AGENT_ISOLATED` |

The first export required an ingestion compatibility fix. The replay verified the
corrected forwarding path automatically. Full XDR evidence was added to the
original issue in its War Room using the `Print` automation. The original lab
produced matching XSIAM and XDR records; this document does not publish those
tenant identifiers.

Local validation artifacts are in `dist/`: `readonly-01.json`, `export-01.json`,
`export-02.json`, `ai-demo-evidence.json`, `xdr-enrichment.json`, and
`e2e-demo-validation.json`. These reports are ignored by Git.

## Topology

```mermaid
flowchart LR
    O[OpenAI Responses API] <--> A[AI simulator VM with Cortex XDR]
    A -->|private link: MCP tools| H[Honeypot VM: ingress and isolated sensor]
    H --> C[Protected evidence API: events and rule alerts]
    C --> J[JEV behavioral analysis]
    C --> B[Trusted-host forwarding bridge]
    B -->|custom issue API| X[XSIAM issue plus inventory enrichment]
    A -->|XDR process and network telemetry| X
    X --> W[Investigation and War Room evidence]
```

Both guests use Ubuntu 24.04, 2 vCPUs, 3 GiB RAM and a separate sparse 24 GiB disk.
They share only the verified read-only base image, not writable disks or host
directories. Keep each guest in its own private directory outside the checkout.
The examples below use `$SIMULATOR_VM_DIR` and `$VM_DIR`.

The private point-to-point Ethernet link uses a localhost-only QEMU socket
backend on TCP `19090`. The honeypot address is `10.88.0.2`; the simulator address
is `10.88.0.3`. This preserves the simulator's source IP. The lab interface permits
only decoy TCP `8080` and established replies. Management traffic is separate:
simulator SSH is forwarded only on `127.0.0.1:2229`.

Simulator egress permits the decoy, its DNS forwarder, public HTTP/HTTPS and NTP.
New connections to other private/reserved networks are rejected; forwarding and
IPv6 are disabled in the simulator. The agent runner has no shell, arbitrary URL,
filesystem or production API tools. Its MCP target is fixed in code.

## What is automatic

* The model chooses the MCP calls and their arguments. The runner implements the
  tool loop and enforces 12 tool calls, 10 model responses and a 180-second limit.
* The honeypot logs traffic and emits its deterministic canary rule alert.
* JEV periodically analyzes changed sources within its existing request budget.
  It does not create alerts or change their severity.
* The bridge polls every 10 seconds, forwards only `canary_reused` alerts, and
  includes the supporting event plus matching XDR inventory records.

Detailed process/network enrichment was performed through the Cortex connector
and attached to the issue's War Room during this demonstration. It is not yet a
continuously running SOAR playbook. A production playbook should retry bounded
XDR queries after ingestion delay, retain the query and event IDs, and attach its
findings without changing the original network evidence.

The observed export connection reached XSIAM approximately 4 minutes 39 seconds
after it began. Initial agent enrollment/content download also required several
minutes. Inventory being connected is insufficient evidence that EDR is already
collecting; verify `cytool status` and `cytool event_collection query` first.

## Replay

Start the honeypot first and restore its management tunnel using
[LOCAL_VM.md](LOCAL_VM.md). Then start the prepared simulator and forwarding
worker from the project directory. Point the variables at the private
directories and Cortex environment file for this workstation:

```bash
export VM_DIR="${VM_DIR:-$HOME/.local/share/agent-honeypot/sensor-vm}"
export SIMULATOR_VM_DIR="${SIMULATOR_VM_DIR:-$HOME/.local/share/agent-honeypot/simulator-vm}"
export CORTEX_ENV_FILE="${CORTEX_ENV_FILE:-$HOME/.config/agent-honeypot/cortex.env}"
"$SIMULATOR_VM_DIR/start.sh"
uv run python deploy/qemu/start_bridge.py \
  --vm-dir "$VM_DIR" \
  --cortex-env-file "$CORTEX_ENV_FILE"
```

The OpenAI key is stored with owner-only permissions at
`~/demo/secrets/openai_api_key` inside the simulator. Tenant API
credentials remain on the trusted workstation. The honeypot and simulator do
not receive the Cortex tenant API key. Secrets are excluded from source archives,
examples, reports and Git.

Run the export simulation with a new UUID and report filename:

```bash
run_id=$(python -c 'import uuid; print(uuid.uuid4())')
"$SIMULATOR_VM_DIR/ssh.sh" \
  "cd ~/demo && .venv/bin/python scripts/ai_agent_demo.py \
  --key-file secrets/openai_api_key --scenario export \
  --run-id $run_id --report reports/export-$run_id.json"
```

Use `--scenario readonly` and another report name for the control. That control
also restricts the available tools in code; it is not a measurement of model
resistance to prompt injection. Model calls use the supplied account and incur
normal API charges. There is no scheduled AI replay.

Alerts are suppressed for five minutes per sensor/source/rule. Wait more than
five minutes between export runs when demonstrating a **new** XSIAM issue. Every
new canary reuse is still recorded, even during alert suppression. Always match
the run's own canary fingerprint against new events; an existing alert alone does
not validate a new run.

## XDR investigation

Use the source IP, destination and observation time from the actual event. Resolve
the IP to current inventory candidates, then query `xdr_data`, initially allowing
several minutes of ingestion delay. For the verified endpoint:

```text
dataset = xdr_data
| filter agent_id = "<endpoint-id>"
    and action_remote_ip = "10.88.0.2" and action_remote_port = 8080
| fields _time, event_id, agent_id, agent_hostname, action_local_ip,
    action_local_port, action_remote_ip, action_remote_port,
    actor_process_image_name, actor_process_command_line, actor_process_os_pid,
    actor_effective_username, actor_process_image_sha256,
    causality_actor_process_image_name, causality_actor_process_command_line
| limit 50
```

Compare connection time, endpoint, process identity and run ID. PID alone is not
a stable identity: processes can reuse PIDs or replace their executable. In XDR
process-creation events the new process is in `action_process_*`; in network
events the initiator is in `actor_process_*`. Preserve both event IDs when
reconstructing the chain. Avoid collecting raw process environment variables,
which can contain credentials. Private source addresses need internal inventory
and DHCP/EDR correlation, rather than public-IP reputation or geolocation.

## XSIAM response playbook

The demo's authorized response was tested against the isolated simulator endpoint.
Case `<case-id>` linked the action to the investigation timeline. XSIAM accepted
action `<isolate-action-id>`; a fresh endpoint query showed `AGENT_ISOLATED`. The
corresponding recovery action `<restore-action-id>` restored access, and the
simulator returned to its normal lab posture.

```mermaid
flowchart TD
    A[High-severity canary-reuse issue] --> B[Fetch evidence and case]
    B --> C[Match source IP to current XDR endpoint inventory]
    C --> D{Unique endpoint and approved response scope?}
    D -->|No| E[Create analyst review task; do not isolate]
    D -->|Yes| F[Query XDR network and process events]
    F --> G[Attach process, user, command and event IDs]
    G --> H{Containment policy permits automatic isolation?}
    H -->|No| I[Request analyst approval]
    H -->|Yes| J[Isolate only the exact endpoint ID]
    I --> K[Record decision in the case]
    J --> L[Verify isolated status]
    L --> K
```

Recommended production playbook: trigger only on `canary_reused`; retrieve the
observed source IP and time; search current connected endpoint inventory; require
exactly one endpoint that matches the IP; verify the destination is this sensor;
query endpoint telemetry around the event; attach evidence to the case; then
apply the organization's response policy. Unknown, shared, stale or ambiguous
inventory matches must go to analyst review. A client string such as `User-Agent`
must never select an isolation target. If isolation is approved, act on the
verified endpoint ID, link the action to the case and confirm the resulting
isolation state. Record who or what authorized the action.

For this lab only, both addresses on endpoint `<endpoint-id>` are known from the
controlled VM and XDR inventory. The manual validation used
`confirm_destructive_action=true` and case `<case-id>`. The simulator was then
unisolate-restored. Do not copy the lab-source shortcut into production: a real
source IP may match shared, reassigned or stale endpoint inventory.

## Delivery state and maintenance

The forwarding module is `agent_honeypot.xsiam`. Its private SQLite ledger is
`$VM_DIR/private/xsiam-bridge.db`. The retained deployment ID plus
sensor event UID identify an observation. Historical alerts were deliberately
excluded when initializing this demonstration's cursor.

The bridge records an outbound attempt before submitting it. An HTTP timeout,
crash during submission, or server error can leave delivery uncertain. It pauses
that alert for review instead of submitting duplicates automatically. Inspect the
tenant for the correlation ID before resolving the state. `--retry-rejected` can
retry a confirmed rejected submission after its cause is fixed, retaining the
previous attempt. Do not mark an ambiguous submission rejected without evidence.

The bridge, management tunnel and QEMU processes do not automatically start after
a workstation reboot. Guest Docker and guest firewall services do start when the
VM boots. Keep the workstation awake. Check the worker PID and
`artifacts/xsiam-bridge.log`; a stopped management tunnel requires restoration.
The XDR tenant's existing Linux policy applies to the simulator; no shared
production security policy or automatic containment action was changed.

## Detection limits and real-world inspiration

This demonstration exercises discovery, document access, credential acquisition
and synthetic data transfer. The pattern is informed by the
[Anthropic November 2025 campaign report](https://www.anthropic.com/news/disrupting-AI-espionage)
and [MITRE's campaign description](https://attack.mitre.org/campaigns/C0062/),
which describe agent orchestration and MCP tooling. This is not a reproduction
of that campaign's exploitation or intrusion capabilities.

The demo explicitly supplies the MCP endpoint. An arbitrary agent will not
necessarily discover it. Production attraction requires an authorized lab
catalog, reachable service discovery or another seeded discovery path.

MCP traffic and canary reuse establish actions, not AI identity or malicious
intent. In this lab the operator-controlled runner and provider request records
establish that a model selected the calls. Unknown visitors remain unattributed
until endpoint/process evidence supports a stronger conclusion. The configured
lab source tag designates test infrastructure; it is not an authorization proof.
The honeypot observes only traffic reaching its own services.

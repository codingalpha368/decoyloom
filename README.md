<p align="center">
  <img src="docs/logo.svg" width="96" height="96" alt="Decoyloom bee">
</p>
<h1 align="center">Decoyloom</h1>
<p align="center"><strong>Trace how clients discover, explore and reuse access to a synthetic MCP workspace.</strong></p>

[![CI](https://github.com/codingalpha368/decoyloom/actions/workflows/ci.yml/badge.svg)](https://github.com/codingalpha368/decoyloom/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.12%2B-blue)](pyproject.toml)

Decoyloom presents a synthetic enterprise workspace over MCP and REST. It records the documents a visitor opens, the credentials they request and where those credentials appear again.

[**Install**](docs/INSTALL.md) · [Run a device exercise](scripts/device_exercise.py) · [Explore management MCP](#real-management-mcp) · [Connect a SIEM](docs/CEF_RECEIVERS.md) · [Security](SECURITY.md)

## First run

On a dedicated Linux host with Python 3.12+, Docker Engine and Compose v2, run this from a clean checkout as a non-root user.

```sh
./install.sh
```

Accept the local defaults and confirm startup. No API key is required. Open [the synthetic workspace](http://127.0.0.1:8080/) or connect a local MCP client to `http://127.0.0.1:8080/mcp`. The authenticated evidence service stays on loopback at port 8081.

**Try a complete investigation** with [the guided demo](docs/INSTALL.md#verify-the-installation). Prefer an isolated trial? Run `uv run python scripts/benchmark_local.py` with Docker and uv to create and remove a disposable stack.

### See a three-client investigation

After a wizard install, run this on the same host. It generates a real lab
alert. Enabled AI workers and SIEM forwarders may process the activity.

```sh
python3 scripts/device_exercise.py --local --scenario relay
```

One client reads a document, another requests an export credential using its
revision, and a third uses the credential. In the private management MCP, call
`list_agent_reports` to see the investigator's evidence. Check
`decision_source` to distinguish a cloud review from a local fallback.

An illustrative report excerpt with synthetic event IDs follows.

```json
{
  "decision_source": "local",
  "pivot": "linked_sessions",
  "relay_event_ids": [21, 28, 29, 34],
  "actor_identity": "not_established"
}
```

## What a canary tells you

| Synthetic exercise | Evidence available to the analyst |
|---|---|
| A client discovers tools and previews a handover | Request timeline, tool choice and session signals |
| It requests a synthetic credential | Credential type, issuing surface and fingerprint |
| The credential appears in a later request | High-severity reuse alert and linked evidence |
| An analyst opens the campaign graph | Event IDs and possible links across sessions, with attribution limits |

A reused credential is evidence of an interaction. It cannot identify a person, prove AI use or establish intent.

## Choose your workflow

* **Investigate** with [read-only MCP and REST](docs/HEADLESS.md), [STIX export](#rest-evidence-api) or redacted [CEF over HTTPS and TLS syslog](docs/CEF_RECEIVERS.md).
* **Plan and review** with the [Deception Architect](docs/ARCHITECT.md) and [Investigator](docs/INVESTIGATOR.md). Use local rules, [Continue with ChatGPT](docs/INSTALL.md#continue-with-chatgpt-preview) where eligible, or OpenAI and Claude API keys. [TypeSafe Jev](#optional-jev-analysis) provides optional post-session advice. Deterministic alerts work offline.
* **Check recovery** with `./install.sh self-test` in a disposable loopback lab. The optional [Guardian timer](docs/INSTALL.md#guardian-host-timer) also restores stopped wizard services.
* **Recover automatically** from process exits, stuck HTTP services and background worker failures. [Troubleshooting guide](docs/INSTALL.md#automatic-troubleshooting-and-recovery).
* **Operate privately** on [a Linux VM](#deployment-options), [split hosts](docs/SPLIT_VM.md) or [private cloud infrastructure](docs/CLOUD.md). Explore the [lab walkthrough](docs/END_TO_END_DEMO.md) and [comparison](docs/COMPETITIVE_BENCHMARK.md).

## Architecture

```text
Workload client -> ingress :8080 -> isolated sensor -> durable outbox -> control :8081
                                                                      | SQLite events/alerts
                                                                      | optional JEV evaluation
Owner/SIEM/MCP client -----------------------------------------------> | REST API + real MCP
```

Three non-root containers, all with read-only root filesystems and dropped capabilities:

* **Ingress** publishes only the decoy port and forwards to one hard-coded sensor origin. It overwrites the original-peer headers using a separate ingress credential. No user-provided URL can select the upstream. It is connected to ingress and sensor networks.
* **Sensor** has only an internal Docker network, a bounded persistent outbox, synthetic fixtures, an ingestion key and the ingress key. It has no management/JEV keys, host filesystem access, Docker socket, shell execution tool or outbound default route.
* **Control** receives observations using an ingestion-only credential and stores events, deterministic alerts and optional JEV analyses. Its published port is loopback-only. Read and analysis-admin credentials are separate.

Use a dedicated VM/VLAN for a LAN deployment. Docker's internal network blocks the sensor's ordinary routed egress; the ingress and control services still have network connectivity for their fixed purposes. This is not a replacement for a hypervisor/firewall boundary.

See the [storage benchmark](docs/STORAGE.md) for retention costs, integrity checks and local sizing guidance.

## Start locally

For manual setup instead of the wizard, use a separate clean checkout. The two setups use different state directories and the same default ports.

```bash
uv sync --frozen
uv run decoyloom init
docker compose up -d --build --wait
uv run python scripts/demo.py
```

`init` creates private random credentials, private data directories and a local `.env`, without printing secrets. Existing credentials are preserved. Nothing is exposed to your LAN by default:

| Interface | Address | Access |
|---|---|---|
| Decoy REST/OpenAPI | `http://127.0.0.1:8080/` | Deliberately unauthenticated synthetic service |
| Decoy MCP | `http://127.0.0.1:8080/mcp` | Same decoy service, real MCP protocol |
| Control REST | `http://127.0.0.1:8081/v1/events` | Read bearer credential |
| Control MCP | `http://127.0.0.1:8081/mcp` | Read bearer credential |
| Control OpenAPI/docs | `http://127.0.0.1:8081/docs` | Read bearer credential |

The demo exercises MCP discovery, project/document reading, synthetic credential issuance and reuse, then verifies the resulting alert over REST and the management MCP. It never uses a real credential or invokes JEV. Demo events are real recorded observations of a known local test; they are not evidence of an intruder.

```bash
docker compose ps
docker compose logs --tail=50
docker compose down
```

Data and secrets remain after `down`. Stopping the services does not delete evidence.

## What is detected

The decoy MCP exposes `list_projects`, `search_documents`, `read_document`, `issue_export_credential`, `export_project`, `list_service_accounts`, `get_integration_config` and `search_audit_logs`, plus synthetic resources `workspace://projects/index`, `workspace://documents/handbook` and `workspace://config/export-policy`, and workspace prompts `summarize-project` and `audit-export-readiness`. REST offers corresponding synthetic workspace functions, including `/api/service-accounts`, `/api/integrations` and `/api/audit-logs`, OpenAPI discovery and small static model-API-shaped endpoints. Unauthenticated discovery documents at `/robots.txt`, `/llms.txt`, `/.well-known/mcp.json` and `/sitemap.xml` advertise the REST OpenAPI and MCP endpoint. No real inference, command execution, filesystem reads, URL fetching or data export occurs. The model endpoints are limited mocks, not complete Ollama/OpenAI implementations.

The public service presents itself as **North Quay Workspace** `2.3.1` by default, with a matching `Server` banner, OpenAPI document, HTML landing page, paginated document and project indexes, and ordinary workspace errors. Operators can select another built-in persona or apply bounded identity overrides; see [Workspace personas](docs/PERSONAS.md). The sensor issues workspace-scoped synthetic credentials: export service tokens, integration API keys, webhook secrets and service-account tokens. They are valid only inside this sensor, expire after one hour and grant access only to synthetic records. Only a credential fingerprint, type, scope, issuance request and reuse correlation are recorded; credential values are redacted. Reuse is correlated across REST, MCP tool arguments, selected request headers and mock model prompts. Documents carry ordinary revision metadata, ETags and hrefs that include the revision. If a later request repeats that revision through a followed link, `If-Match`, `If-None-Match` or other echoed metadata, the sensor records `canary.followed`. The public copy does not instruct assistants to quote the revision.

| Evidence | Rule | Initial severity |
|---|---|---|
| MCP enumeration | `mcp_discovery` | Low |
| Agent discovery document | `agent_discovery` | Low |
| API schema/model discovery | `api_discovery` | Low |
| Workspace REST operation | `api_invoked` | Medium |
| Mock inference request | `model_endpoint_used` | Medium |
| Decoy MCP tool call | `tool_invoked` | Medium |
| Decoy MCP resource read | `resource_read` | Medium |
| Synthetic credential requested | `credential_requested` | Medium |
| Session notice canary repeated | `canary_followed` | Medium |
| Issued synthetic credential reused | `canary_reused` | High |
| Path traversal in a path, ID or query | `path_traversal` | Medium |
| Encoded parameter payload | `param_obfuscation` | Medium |
| Instruction-override probe | `prompt_injection_probe` | Medium |
| Rapid enumeration burst | `rapid_enumeration` | Medium |
| Request rejected by Host/Origin/rate/size/timeout checks | `request_rejected` | Low |

Rules deduplicate by sensor, source IP, client fingerprint and rule for five minutes. Credential reuse with a recorded canary ID uses the sensor, source, session and synthetic credential fingerprint instead. Two different credentials can raise separate high alerts in the same session. Every event is still recorded. Configure `KNOWN_SCANNER_CIDRS` to label known scanners; the label does not erase observations or suppress canary evidence.

These observations establish interaction with a decoy. They do **not** prove that the caller is an AI agent, that a specific person owns it, or that its activity is unauthorized. MCP client names are self-asserted. Sessions are reconstructed from source IP, client fingerprint and a 30-minute idle window. Legacy Streamable HTTP handshakes use up to 32 SDK sessions with a 120-second idle timeout. Optional GET streams return 405. Ingress limits upstream connections to 32 and bounds response buffering to 1 MiB and ten seconds. Modern clients remain sessionless. Legacy session IDs correlate requests within a source address and can be copied. For sessionless clients the fingerprint includes User-Agent, language, MCP protocol version, `mcp-session-id` when a client sends one, and the self-asserted MCP client name and version, so two lab or visitor clients behind one address can split when those fields differ. Each session stores timing features plus a deterministic label such as `likely LLM agent`, `scripted scanner`, `human` or `unclear`, with a confidence value and the protocol signals used. Timing uses visitor requests only: canary correlation events and Streamable HTTP chatter such as GET streams, DELETE close, `ping` and notifications are recorded as session-lifetime evidence and are not treated as think-time. Those signals include MCP initialize/`clientInfo`, tool discovery order, resource listing followed by a read, retrieval of `/llms.txt` or `/.well-known/mcp.json`, retries, header order, think-time gaps and revision reuse. Fetching `llms.txt` or the MCP well-known document strengthens the `likely LLM agent` score against a generic scripted scanner; it still does not prove that the caller is an agent. The sensor never attributes a session to a specific model. Source IP alone can still combine clients that share address, User-Agent and MCP client name; correlate with DHCP/EDR/asset inventory before attributing a device. Standard network scanning can hit the decoys, while agents with a fixed tool list may never discover them. This sensor sees its own traffic, not every agent operating on the LAN.

Owner session reports include [interaction stages and supporting event IDs](docs/LOCAL_CONSOLE.md#interaction-stages). The [twelve interconnected attachments](docs/LOCAL_CONSOLE.md#related-document-evidence) describe one fictional project across finance, operations, governance and security. The sensor records response byte counts and elapsed application time without retaining response bodies.

## REST evidence API

Authenticate with `Authorization: Bearer <read credential>`. Do not give the ingestion credential to a monitoring client.

* `GET /v1/intelligence?minutes=60`
* `GET /v1/intel/stix?minutes=60&limit=100&min_severity=...`
* `GET /v1/events?after_id=0&limit=100&source_ip=...&kind=...&session_id=...`
* `GET /v1/events/{event_id}`
* `GET /v1/alerts?after_id=0&limit=100&source_ip=...&session_id=...`
* `GET /v1/analyses?after_id=0&limit=100&session_id=...`
* `GET /v1/sessions?after_id=&limit=100&source_ip=...&fingerprint=...`
* `GET /v1/sessions/{session_id}`
* `GET /v1/sessions/{session_id}/stix`
* `GET /v1/sessions/{session_id}/chains`
* `GET /v1/stats`

Pages use monotonically increasing IDs, `next_after_id` and `has_more`; limits are 1–500. Check `cursor_expired` when resuming an old cursor. Non-numeric event IDs return 400. Events include the sensor observation time, collector arrival time, monotonic sensor sequence, source IP and port, session ID, client fingerprint, redacted allowlisted headers, redacted query string, request IDs and scanner labeling. Alerts contain an `event_id` that can be used to retrieve the supporting observation. Save a polling cursor only after consuming a page successfully.

`uv run python examples/read_logs.py` demonstrates reading JSONL without placing credentials in process arguments. A SIEM can poll `/v1/alerts` and retrieve the associated event. Session details include additive `attack_mapping` metadata. Bounded STIX 2.1 bundles for TIP, MISP, OpenCTI or XSIAM ingestion are documented in [STIX export](docs/STIX_EXPORT.md). The optional trusted-host XSIAM bridge forwards `canary_reused` alerts through the custom issue API, with the original evidence and XDR inventory candidates. It maintains a durable delivery ledger and pauses ambiguous submissions for review. The live lab bridge is enabled; see the [end-to-end guide](docs/END_TO_END_DEMO.md).

The sensor-to-control `POST /ingest` uses a different bearer credential and stable event UIDs for retry deduplication. Delivery is at least once within retained history. The sensor stamps `observed_at` and a monotonic `sequence` when it records the event; control stores that observation time and a separate `ingested_at` arrival time. Scanner authorization labels are assigned by the control service. A compromised sensor/ingestion key can forge observations; logs are not signed forensic attestations.

## Real management MCP

Built with the official Python MCP SDK. It exposes **only**:

* `list_events`
* `get_event`
* `list_alerts`
* `list_analyses`
* `list_sessions`
* `get_session`
* `session_activity` pages through a session by event ID.
* `get_intelligence` summarizes sources and deduplicated alert rules with evidence IDs.
* `export_stix_intel` returns a bounded STIX 2.1 intelligence-window bundle.
* `export_session_stix` returns a session-scoped STIX 2.1 bundle.
* `get_session_chains` returns multi-hop canary chain correlation for one session.
* `get_statistics`
* `list_agent_reports` reads [automatic private investigations and exercise drafts](docs/INVESTIGATOR.md). The wizard defaults to local investigations. Manual Compose defaults to off.
* `list_deception_plans` reads [scheduled coverage reviews and synthetic scenario drafts](docs/ARCHITECT.md).
* `get_campaign_graph`, `get_attack_timeline`, `get_device_history`, `get_investigation_report`, `get_threat_intelligence`, `compare_sessions` and `get_sensor_health` support [headless investigations over MCP and REST](docs/HEADLESS.md).

All tools have read-only annotations. They cannot change the sensor, execute commands, clear logs or trigger paid inference. Responses mark event text as untrusted network observations. An agent reading a log must treat any instructions inside it as evidence, not follow them.

For local clients, copy and adapt `examples/mcp-stdio.json`. The stdio server calls the control REST API with the read credential; keep that file outside chat prompts and version control. The HTTP transport is also available on `/mcp`, with the same bearer authentication. This MVP uses service credentials, not an OAuth login flow; HTTP clients must support custom Authorization headers. Use stdio or an SSH tunnel locally. A remote deployment needs an authenticated TLS/VPN boundary; do not publish the plaintext control port.

## Optional JEV analysis

JEV is **disabled by default** and the API-key file starts empty. Place a TypeSafe key in `secrets/typesafe_api_key`, set `JEV_ENABLED=true` in `.env`, then recreate control:

```bash
docker compose up -d --force-recreate control
```

Enabling this sends TypeSafe up to 12 recent actions, numeric evidence IDs and a pseudonym derived from the source address using a private salt. The action vocabulary covers known routes, tools, HTTP and RPC methods, status, command presence, RPC errors and canary event kinds. Raw arguments, commands, headers, client names, document IDs and the deterministic label stay local. The owner MCP tool `get_session` returns the latest `jev_review` with its evidence cutoff. The stored analysis separates `actor_hypothesis` and `review_suggestion` from the deterministic fallback's `actor_type` and `escalation`. A script can reproduce an MCP handshake, discovery and calls, so protocol-only evidence now yields `unclear`. Historical session labels update on new evidence.

For an eligible three-session relay, the same request can also include four
allowlisted action summaries from the linked sessions and one additional
objective question. [Campaign review](docs/HEADLESS.md#campaign-review)
describes the privacy boundary, timing and controls.

The background worker runs every 60 seconds with a persisted budget of 20 evaluations/hour. It considers changed sessions after 30 minutes of inactivity with at least two events in the last hour and includes evidence IDs. It asks Choice questions about the observed objective, actor type (`human`, `scripted_scanner`, `llm_agent`, `unclear`) and escalation (`observe`, `investigate`, `escalate`), plus a Noul question about evidence of following prior responses. Results store the actual model, probabilities and confidence. They never establish AI identity, a specific model, or authorization, and do not automatically block devices. Rule alerts and deterministic session labels are independent of JEV availability. If JEV fails, the stored analysis keeps a deterministic actor-type, confidence, signals and escalation fallback derived from session protocol evidence. Failed evaluations are recorded as failures; inference is not retried until the session has new evidence. Enabled analysis requires `jev-1.16.0`, IP pseudonymization and a configured salt. The response model ID is stored with each analysis.

The separately admin-authenticated `POST /v1/analysis/run` can request a bounded evaluation pass. The read-only MCP cannot invoke it.

## Storage and input bounds

* Default control history: seven days / 100,000 events, pruned on ingestion. The `internet` profile defaults to three days / 50,000 events. Idle databases are not time-pruned until the next event; the disk remains bounded by the event cap and payload bounds.
* Outbox: 10,000 pending events, persisted across restart. Saturation rejects new requests with 503 instead of silently accepting unlogged activity. Permanent collector rejections such as HTTP 422 are moved to a dead-letter table so the queue can continue. Watch sensor `/healthz` on the internal sensor network for delivery backlog/errors. Public ingress `/healthz` returns only `{"status":"ok"}`.
* Canary store: at most 10,000 live one-hour tokens. When the cap is reached, the oldest tokens are expired and a capacity event is recorded; issuance still returns a normal decoy credential.
* Request bodies: 8 KiB at ingress/sensor, 32 KiB at the evidence API. Header blocks are limited to 16 KiB. Body reception timeout: five seconds. Decoy input: 120 requests/minute/source and a bounded source table. No client-supplied forwarding header is accepted without the private ingress credential.
* Host allowlist and Origin checks apply before handlers. Rejected requests are recorded as `request.rejected` events, with per-source and global budgets so logging cannot become a denial-of-service path. Ingress forwards a bounded allowlist of client headers, including `User-Agent`, plus the source port and query string. Authorization, cookies and other secret headers are not forwarded or stored. If those secret headers contain a live synthetic credential, ingress forwards only SHA-256 digests so the sensor can correlate reuse. Query strings are stored after redacting sensitive parameter names. Recognized sensitive JSON fields are masked, text fields and nesting are truncated. Treat all retained text as potentially sensitive/untrusted.

SQLite files need a private local SSD directory. Budget disk space and protect backups separately. Resource limits are defaults, not measured capacity guarantees.

## Deployment options

| Environment | Recommended setup | Validation |
| --- | --- | --- |
| Internal security pilot | One dedicated Linux x86-64 VM per sensor, running the three Compose services | QEMU/KVM is the documented reference environment |
| Private cloud workloads | [Cloud VM configuration](docs/CLOUD.md) for AWS, Azure or Google Cloud | Compose tested locally, provider acceptance pending |
| Development and acceptance testing | The same Compose stack on a Linux x86-64 host with loopback bindings | Automated tests and synthetic replay |
| External collection | Separate isolated infrastructure with a dedicated TLS terminator | Design only, pending authorization |

The VM gives the security team an independent patching schedule, network policy and recovery boundary. Compose keeps the ingress, sensor and control credentials and network access separate. Each installation owns its SQLite evidence store and delivery spool. Keep one instance of each service per stack. Cluster failover and shared database storage are outside the validated scope.

### Internal pilot acceptance

1. Build from a reviewed commit with the pinned image and frozen dependency lock. Generate fresh credentials per installation. Keep the application and evidence volumes separate from production workloads.
2. Start on loopback. Run the demo and replay on a clean test instance. Confirm the alert links to its evidence and that the read credential cannot trigger analysis.
3. Keep control on loopback. Any LAN exposure requires separate approval for the intended ingress address, host allowlist and client networks. Verify source attribution from an approved test client before using the data for investigations.
4. Assign an owner for alert triage, retention, upgrades and recovery. Verify that the SIEM integration resumes from a saved event cursor. Review [capacity and recovery checks](docs/EXTERNAL_SENSOR.md#capacity-and-recovery) before expanding the pilot.

## Two-VM alternative

The [split deployment guide](docs/SPLIT_VM.md) covers a separate sensor and management VM, mutual TLS for event ingestion, a private owner tunnel and a public IP certificate. The local acceptance test simulates the link. Provider deployment remains pending.

## AWS release candidate

[Operator guide](docs/AWS.md) · [CloudFormation](deploy/aws/stack.yaml) · [Runtime overlay](compose.aws.yaml)

The AWS configuration defaults to a disabled CloudFront distribution with an AWS-assigned HTTPS hostname and a private load balancer. No domain purchase is required. Once enabled, the visitor endpoint serves the synthetic REST workspace and its decoy MCP tools. Management MCP and the evidence API require the owner read credential over a private tunnel. The AWS artifacts have passed local acceptance. Provider deployment, IAM enforcement and public traffic remain unverified.

[Private Prometheus monitoring](docs/MONITORING.md) · [Competitor comparison](docs/COMPETITIVE_BENCHMARK.md)

[Adaptive project references and campaign investigations](docs/LOCAL_CONSOLE.md#project-context-and-possible-campaigns) cover retained handoffs and similar workflows across sensors.

## External sensor preparation

An internet-facing sensor is a later, isolated deployment. This repository includes a configuration profile, Compose overlay, IP pseudonymization for optional JEV analysis, shorter retention defaults, TLS termination guidance and a hardening checklist. It does not publish the service, install certificates or change host firewalls. See [External sensor preparation](docs/EXTERNAL_SENSOR.md) and [TLS termination](docs/TLS_TERMINATION.md). Do not apply `compose.internet.yaml` until that checklist is complete.

## Validation

```bash
uv run ruff check src tests scripts examples
uv run pytest -q
docker compose up -d --build --wait
uv run python scripts/demo.py
```

Tests cover credential separation, pagination, input bounds, source handling, fingerprint telemetry, rejection logging, session reconstruction, redaction, canary correlation, retry persistence, retention, deterministic alerting, management MCP calls and the actual TypeSafe SDK contract with a mocked HTTP transport. GitHub Actions runs `ruff` and `pytest`. Live JEV quality, arbitrary third-party client interoperability, source attribution across routed networks and sustained throughput require pilot validation.

References: [official MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk), [TypeSafe Python SDK](https://docs.typesafe.ai/sdk/python).

[Extreme Lab](docs/LOCAL_CONSOLE.md#extreme-lab--private-workstation-only) adds passive Linux neighbor evidence and a response simulation for approved VLAN exercises.

The private dashboard provides [automatic investigation reports and previous sightings](docs/LOCAL_CONSOLE.md#automatic-investigations-and-previous-sightings), including linked timelines and JSON downloads.

The private MCP dashboard shows [sensor delivery health](docs/LOCAL_CONSOLE.md#is-evidence-arriving), including stale reports, queued events and overflow counts.

For explicitly authorized LAN testing, see the [private subnet exercise](docs/LOCAL_CONSOLE.md#approved-private-subnet-exercise).

Run a [portable device exercise](docs/LOCAL_CONSOLE.md#exercise-from-another-device) to verify synthetic file and MCP activity through an existing SSH tunnel.

For a disposable local check of the demo, all five lab replays and identical-client conversation separation, see [Testing conversation separation](docs/LOCAL_CONSOLE.md#testing-conversation-separation).

For one-way CEF alert delivery without endpoint lookups, see [Passive XSIAM HTTP logs](docs/PASSIVE_HTTP.md).

See [Portable CEF receivers](docs/CEF_RECEIVERS.md) for independent HTTPS and TLS syslog delivery to additional SIEMs.
See [stream continuity and recovery](docs/CEF_RECOVERY.md#stream-continuity) for retention gaps, source changes and restore checks.

See [STIX 2.1 threat intel export](docs/STIX_EXPORT.md) for MITRE ATT&CK, MITRE ATLAS and OWASP MCP/LLM/Agentic mappings plus TIP ingestion examples.

See [Workspace personas](docs/PERSONAS.md) for built-in workspace identities, latency jitter and public-surface hardening.

See [Competitive benchmark](docs/COMPETITIVE_BENCHMARK.md) for a factual architectural comparison with other public deception projects.

## Contributing and license

See [contribution guidelines](CONTRIBUTING.md) and the [Apache License 2.0](LICENSE).

### Investigation and monitoring updates

Project overviews can show the last two distinct synthetic document previews
within the active marker window. These are catalog references. Clients sharing
the same observed context may see the same history.

Private investigation reports include `investigation.same_sensor_workflows`
alongside cross-sensor `similar_workflows`. Each match cites the three request
events and synthetic credential reuse. The bounded comparison samples the
latest 32 reuse events and returns up to five matches per group. Shared client
defaults or independent replays may explain a match. Similarity does not
establish identity or change the session label.

Private Prometheus gauges include `decoyloom_delivery_lag_max_ms` over the
latest 256 events (including clock skew), `decoyloom_investigations_pending`,
`decoyloom_investigations_overdue` and `decoyloom_worker_retries_buffered`
(up to 32 entries since control started).

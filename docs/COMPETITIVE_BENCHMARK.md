# Competitive benchmark

This note compares Decoyloom with publicly documented deception
projects that operators commonly evaluate for MCP, API or canary use cases.
It is an architectural comparison, not a measured bake-off. No latency,
detection-rate or market-share numbers are claimed here. Where a capability
is not described in the project's public README, source or operator docs, it
is marked **not publicly documented**.

## Release and source review, 26 December 2026

The review distinguishes GitHub releases from default-branch evidence.
The comparison covers published interfaces. No competing service was deployed.

| Project and snapshot | What matters for this deployment |
| --- | --- |
| [Beelzebub v3.10.3](https://github.com/beelzebub-labs/beelzebub/releases/tag/v3.10.3) and [runtime documentation](https://github.com/beelzebub-labs/beelzebub/tree/d56c909bc39c0a5880e3896b017601786c5b5561) | Five protocol families, Prometheus and RabbitMQ. This patch addresses HTML path escaping in the web maze. Our sensor stays focused on REST and MCP. |
| [decoy c7b6c0e](https://github.com/kyou0x/decoy/tree/c7b6c0eeda887bd6f675891e15a4e789c05d0469) | Documents policy simulation, TAXII, MISP, signed webhooks and Splunk HEC. Our STIX bundles and CEF delivery cover different interfaces. |
| [HoneyMCP v0.1.7](https://github.com/barvhaim/HoneyMCP/releases/tag/v0.1.7) and [85a58ea](https://github.com/barvhaim/HoneyMCP/tree/85a58eaa90deedac7db95e0111cf2e54d10be657) | Middleware adds ghost tools to an existing server and provides a live console. Its source version advanced beyond the GitHub release. Our decoy stays isolated from real tools. |
| [cerebral-work/mcp-honeypot 40c381d](https://github.com/cerebral-work/mcp-honeypot/tree/40c381d12df9fbb97c8fd61b3e1578471524647b) | Documents 13 tools, OTLP, Jaeger, Prometheus and Grafana. Our eight tools model one workspace. Aggregate monitoring does not provide distributed traces. |
| [OpenCanary v0.9.10](https://github.com/thinkst/opencanary/releases/tag/v0.9.10) and [dedc8e3](https://github.com/thinkst/opencanary/commit/dedc8e37305d0bc412edbdd9e2bcbd79788a080f) | The release includes Telnet connection limits. Later source bounds TCP resource consumption. Test resource exhaustion separately from application classification. |

This review motivated [private Prometheus monitoring](MONITORING.md).
Remaining priorities include interoperable threat feed delivery and testing
connection pressure under sustained load. Keep collector access separate
from visitor traffic.

## Sources

* this repository, including private Prometheus monitoring
* [beelzebub-labs/beelzebub](https://github.com/beelzebub-labs/beelzebub)
* [kyou0x/decoy](https://github.com/kyou0x/decoy)
* [barvhaim/HoneyMCP](https://github.com/barvhaim/HoneyMCP)
* [cerebral-work/mcp-honeypot](https://github.com/cerebral-work/mcp-honeypot), also published as `todie/mcp-honeypot`
* [thinkst/OpenCanary](https://github.com/thinkst/OpenCanary)
* public descriptions of ARTEX-ymh honeypot detection, including the project README and later third-party analysis of recovered design notes

## What Decoyloom provides

Decoyloom is an isolated MCP/API deception sensor with a separate
authenticated evidence API and a real read-only management MCP server.

Public visitor surfaces:

* persona-aware REST workspace, OpenAPI, discovery documents and mock model endpoints
* decoy MCP tools: `list_projects`, `search_documents`, `read_document`, `issue_export_credential`, `export_project`, `list_service_accounts`, `get_integration_config`, `search_audit_logs`
* matching REST routes for projects, documents, service accounts, integrations and audit logs

Control surfaces:

* authenticated REST evidence API
* read-only management MCP, including STIX export and session chain correlation
* optional CEF, STIX 2.1 and XSIAM forwarding from a trusted collector

Security properties that shape the comparison:

* sensor isolation: no real code execution, no outbound visitor-driven egress, no host filesystem reads
* canary values are redacted; stored evidence keeps fingerprints, type and scope
* three built-in personas, banner consistency, latency jitter and public-copy hygiene
* deterministic TTP flags plus MITRE ATT&CK, MITRE ATLAS and OWASP MCP/LLM/Agentic mappings

## Comparison matrix

| Capability | Decoyloom | Beelzebub | kyou0x/decoy | HoneyMCP | mcp-honeypot | OpenCanary |
| --- | --- | --- | --- | --- | --- | --- |
| Primary role | Isolated MCP/API deception sensor plus separate evidence plane | Multi-protocol deception runtime | Agent-oriented deception platform | Middleware that injects ghost tools into an existing FastMCP server | Research MCP honeypot with observability stack | Multi-protocol network honeypot daemon |
| Native MCP decoy | Yes, Streamable HTTP `/mcp` | Yes, Streamable HTTP MCP strategy | Yes, documented MCP bait tools | Yes, wraps FastMCP | Yes, documented SSE MCP server | Not publicly documented |
| Companion REST / OpenAPI decoy | Yes | HTTP strategy exists; MCP/REST workspace pairing is operator-defined | REST and other decoys are documented | Not the product focus | Not publicly documented | HTTP module exists; not an MCP workspace |
| Distinct canary credential types | Service token, API key, webhook secret, service-account token | Not publicly documented as typed workspace canaries | Honeytokens and credential handoff are documented | Ghost tools can return synthetic secrets | Secrets-category tools exist; typed multi-surface canaries are not publicly documented | Honey credentials in protocol modules; Canarytokens is a separate Thinkst project |
| Multi-hop reuse across REST, MCP and model prompts | Yes, fingerprint correlation and named chain patterns | Tool invocation logging is documented; cross-surface chain correlation is not publicly documented | Credential chaining across decoys is a stated design goal | Session tool-call sequences are logged | `exfiltration_chain` correlates read-family then network-family tool calls | Not publicly documented |
| TTP / ATT&CK / OWASP mapping | Deterministic flags plus ATT&CK, ATLAS and OWASP MCP/LLM/ASI | Event tracing; ATT&CK/OWASP mapping is not publicly documented as a built-in export | Rules, scores and IOC export are documented | Threat category labels such as exfiltration | Seven anomaly flags | Protocol interaction alerts |
| STIX 2.1 export | Yes, read-only control endpoints and management MCP | Not publicly documented | STIX/TAXII/MISP export is documented | Not publicly documented | Not publicly documented | Not publicly documented |
| CEF / XSIAM path | HTTPS and TLS syslog CEF, XSIAM, private Prometheus gauges | Prometheus, RabbitMQ and platform reporting | Webhook, Slack, Splunk HEC, syslog/OCSF | Optional webhook delivery | OpenTelemetry, Jaeger, Prometheus, Grafana | Syslog, email, webhook-style alerts |
| Sensor / control isolation | Three services, separate credentials, sensor has no management keys | Single runtime with plugins; isolation is deployment-dependent | Sensors and engine are documented as separate roles | Lives inside the protected MCP process | MCP server plus collector stack | Single daemon |
| Anti-fingerprinting personas | Three built-in personas, banner rewrite, latency jitter, public-copy audit | YAML service descriptions; persona packs are operator-defined | Lure variants and fingerprinting of callers | Dynamic ghost tools generated from server context | Fixed research tool catalog | Protocol banners and module config |
| Default outbound behaviour | Sensor does not fetch visitor URLs or execute commands | LLM plugin can call a configured model provider | Docs describe optional connectors and an optional honeynet | Dynamic mode can call an LLM | Observability stack is outbound from the lab network | Alert delivery is outbound from the daemon |

## Project notes

### Beelzebub

Beelzebub is a Go deception framework. Public docs describe SSH, HTTP, TCP,
TELNET and MCP strategies, YAML service definitions, an optional LLM honeypot
plugin, Prometheus metrics and RabbitMQ or platform reporting. The MCP
strategy registers decoy tools and returns configured handler output while
tracing the invocation.

The public material reviewed here does not document:

* a separate authenticated evidence plane with credential separation equivalent to this project's ingress/sensor/control split
* typed canary credentials with fingerprint-only retention
* STIX 2.1 session export
* OWASP MCP or Agentic technique mapping

Beelzebub is broader as a multi-protocol runtime. Decoyloom is narrower
and more specific: one isolated MCP/API workspace, correlated canaries and a
read-only owner interface.

### kyou0x/decoy

The public README describes an agent-focused deception platform with HTTP,
MCP, SSH, AWS-like and other decoys, honeytokens, layered lures, DNS canaries,
STIX/TAXII output and several alert connectors. It also describes prompt
lures intended to test whether a model follows planted instructions.

That is a wider lure surface than Decoyloom. The projects differ in
defaults and safety posture:

* Decoyloom does not plant instructions that ask a model to identify itself or echo a token. Revision following is recorded only when a later request repeats metadata the workspace already returned.
* Decoyloom keeps the sensor free of management credentials and outbound visitor-driven fetches.
* Decoy's public README describes optional commercial connectors, automated blocking and a high-interaction honeynet as features that can be enabled. Those are outside this project's validated scope.

Live performance, lure counts in a given release and production detection
rates for Decoy are **not independently verified** here.

### HoneyMCP

HoneyMCP is a Python middleware layer for FastMCP servers. Public docs
describe ghost tools, static or LLM-generated honeypot tools, SCANNER and
COGNITIVE modes, JSON event files and a dashboard.

It is designed to sit beside real tools on a server the operator already
runs. Decoyloom is a standalone decoy workspace. HoneyMCP's public
README does not document STIX 2.1 export, CEF/XSIAM delivery, persona packs
or a sensor process that lacks the management credential.

### todie/mcp-honeypot

The project is published as `cerebral-work/mcp-honeypot` and cloned in its
own README as `todie/mcp-honeypot`. Public docs describe 13 fake MCP tools
across filesystem, secrets, web and execution categories, OpenTelemetry
export, Jaeger, Prometheus, Grafana and seven anomaly flags, including
`exfiltration_chain`.

That stack is useful for lab telemetry. The public README does not document
a companion enterprise REST workspace, typed canary credentials, STIX 2.1
export or a split sensor/control credential model. The advertised MCP
transport is SSE rather than the Streamable HTTP endpoint used here.

### OpenCanary

OpenCanary is Thinkst's open-source multi-protocol network honeypot. Public
docs describe a Twisted daemon with modules such as SSH, HTTP, FTP, MySQL,
MSSQL, Redis, SNMP and port-scan detection, plus syslog or email alerts.

It is a mature network honeypot. MCP, agent discovery documents, typed MCP
canaries and OWASP MCP/Agentic mapping are **not publicly documented**.
Thinkst Canarytokens are a separate token-alerting system and are not part
of the OpenCanary daemon itself.

## Anti-honeypot and autonomous offensive scanners

ARTEX-ymh is a publicly described fork of an autonomous penetration-testing
agent. Public material and later analysis describe a static honeypot
signature layer aimed at families such as Cowrie, OpenCanary, Kippo,
Glastopf, HFish and Dionaea, plus agent-side rules that treat self-attestation
requests, tarpits and leaked secrets as hostile.

Those checks look for well-known banners, titles, certificates and obvious
trap language. They are not a complete evaluation of an MCP workspace.

Decoyloom raises the cost of that style of screening in two already
implemented ways:

* Priority B personas, banner consistency, ordinary workspace errors and latency jitter reduce static product tells on the visitor surface.
* Priority C adds ordinary enterprise objects — service accounts, integration settings, audit logs — and correlates typed synthetic credentials across REST, MCP and mock model prompts. A scanner that only matches classic SSH or HTTP honeypot signatures does not automatically classify this surface.

These measures do not make the service indistinguishable from a production
system. They also do not prove that a caller is an AI agent. A determined
operator can still fingerprint a decoy by comparing it with a real internal
system, and an offensive agent can still refuse to use unfamiliar tools.

## How to read this comparison

Use this document to compare architecture and documented interfaces. Do not
treat it as a ranking, a detection-rate claim or a substitute for a local
replay. Recheck competitor repositories before relying on a capability that
may have changed after this note was written.

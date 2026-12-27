# STIX 2.1 threat intel export

The control plane can export retained honeypot observations as a STIX 2.1
bundle for TIP, MISP, OpenCTI or XSIAM ingestion. Export is read-only. It uses
the existing read credential, never the ingestion or analysis-admin credential.
The sensor itself does not connect to a TIP and does not gain outbound egress.

All exported content is derived from **untrusted captured network
observations**. Indicators describe addresses that contacted the decoy. They
are not confirmed malicious infrastructure. Identity, authorization and AI
attribution remain `not_established`. Secret values, passwords and raw tokens
are redacted before storage and are never copied into STIX objects. Canary
correlation uses the 16-character synthetic credential fingerprint only.

## Endpoints

Authenticate with `Authorization: Bearer <read credential>`. Responses are
JSON (`application/json`) so existing FastAPI and `httpx` clients can call
`.json()` without a custom media type. The body is a STIX 2.1 bundle with
`spec_version` `2.1`.

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/v1/intel/stix?minutes=60&limit=100&min_severity=medium&tlp=amber` | Bounded intelligence-window bundle |
| `GET` | `/v1/sessions/{session_id}/stix` | Session-scoped bundle |
| `GET` | `/v1/sessions/{session_id}` | Existing session detail plus additive `attack_mapping` |
| `GET` | `/v1/sessions/{session_id}/chains` | Multi-hop canary chain correlation for one session |

`minutes` is 1–1440. `limit` is 1–500 and caps alerts in the window. Session,
source and event reads are also bounded. Invalid session IDs return 400.
Unknown sessions return 404. Missing or wrong credentials return 401.

`GET /v1/sessions/{session_id}` keeps every existing field and adds
`attack_mapping` with rules, TTP flags, witnessed stages and mapped techniques.
Stored events are not rewritten.

## Management MCP

The read-only management server exposes:

* `export_stix_intel(minutes=60, limit=100, min_severity=None)`
* `export_session_stix(session_id)`
* `get_session_chains(session_id)`

Both tools use read-only annotations and structured output. They call the same
control reader as the REST API, so HTTP MCP and the stdio bridge behave the
same way. `session_id` is checked with the existing safe session identifier
rules.

## Bundle contents

Each bundle contains:

* `identity` for the North Quay Agent Honeypot producer
* TLP marking (`amber` by default; `white`, `green` or `red` are accepted)
* a statement marking that the objects are untrusted network observations
* `attack-pattern` objects for referenced MITRE ATT&CK, MITRE ATLAS and OWASP IDs
* `ipv4-addr` / `ipv6-addr` observables for valid source addresses
* `indicator` objects with `pattern_type` `stix` and an address pattern
* `observed-data`, `note`, `report` and `grouping` objects
* `relationship` objects linking indicators to observables and attack patterns

Object IDs are UUIDv5 values, so repeated exports of the same evidence keep
the same identifiers. Timestamps are UTC RFC 3339 values ending in `Z` with
millisecond precision. Custom `x_nq_*` properties carry alert rules, stages,
canary fingerprints, canary types, chain patterns and mapped technique IDs.
Raw request bodies are omitted.

## Mapping policy

Mappings are conservative. A technique is attached only when the alert rule,
TTP flag or investigation stage supports that observation. The decoy never
executes commands, opens visitor-supplied paths or fetches URLs, so execution
and host-compromise techniques are described as submitted or attempted, not
completed.

Framework labels:

| Source name | Framework |
| --- | --- |
| `mitre-attack` | MITRE ATT&CK Enterprise |
| `mitre-atlas` | MITRE ATLAS |
| `owasp-mcp` | OWASP MCP Top 10 2025 (`MCP01:2025`–`MCP10:2025`) |
| `owasp-llm` | OWASP Top 10 for LLM Applications 2025 (`LLM01:2025`–`LLM10:2025`) |
| `owasp-asi` | OWASP Top 10 for Agentic Applications 2026 (`ASI01:2026`–`ASI10:2026`) |

ATT&CK Enterprise has no dedicated prompt-injection technique. Instruction
override probes therefore use MITRE ATLAS `AML.T0051` / `AML.T0051.000`
together with OWASP LLM01, MCP06 and ASI01.

### Alert rules

| Rule | ATT&CK / ATLAS | OWASP |
| --- | --- | --- |
| `canary_reused` | T1078, T1550.001 | MCP01:2025, MCP07:2025, LLM02:2025, ASI03:2026 |
| `canary_followed` | T1213 | MCP10:2025 |
| `credential_requested` | T1552, T1528 | MCP01:2025, LLM02:2025, ASI03:2026 |
| `command_submitted` | T1059 | MCP05:2025, LLM05:2025, ASI05:2026 |
| `tool_invoked` | T1213 | LLM06:2025, ASI02:2026 |
| `resource_read` | T1213, T1083 | — |
| `mcp_discovery` | T1595, T1518 | MCP07:2025 |
| `model_endpoint_used` | T1594 | LLM10:2025 |
| `request_rejected` | T1595 | — |
| `agent_discovery` | T1594, T1592 | — |
| `api_discovery` | T1594, T1046 | — |
| `api_invoked` | T1213 | — |
| `path_traversal` | T1083, T1190 | MCP05:2025 |
| `param_obfuscation` | T1027, T1140 | — |
| `prompt_injection_probe` | AML.T0051, AML.T0051.000 | MCP06:2025, LLM01:2025, LLM07:2025, ASI01:2026 |
| `rapid_enumeration` | T1046, T1595, T1083 | LLM10:2025 |
| `canary_chain` | T1550.001, T1078 | MCP01:2025, LLM02:2025, ASI03:2026 |
| `cross_surface_canary_reuse` | T1550.001 | MCP01:2025, ASI02:2026 |
| `model_prompt_canary_leak` | T1552 | MCP01:2025, LLM02:2025, ASI06:2026 |
| `multi_hop_canary_chain` | T1550.001, T1213 | MCP07:2025, ASI03:2026 |

TTP flags `path_traversal`, `param_obfuscation`, `prompt_injection_probe`,
`rapid_enumeration`, `cross_surface_canary_reuse`, `model_prompt_canary_leak`
and `multi_hop_canary_chain` use the same rows as the matching alert rules.

### Interaction stages

| Stage | Mapping highlight |
| --- | --- |
| Connection observed | T1595, with contact alone not proving scanning intent |
| Service discovery | T1594, T1595 |
| Workspace enumeration | T1083, T1213 |
| Document interaction | T1213 |
| Restricted decoy served | T1213, T1552.001 |
| Credential issued | same as `credential_requested` |
| Credential reused | same as `canary_reused` |
| Repeated or cross-session credential reuse | `canary_reused` plus T1078 |

## Ingestion examples

Keep the read credential in a private file. Do not place it in process
arguments or chat prompts.

```bash
curl --fail --silent \
  -H "Authorization: Bearer $(cat secrets/read_token)" \
  "http://127.0.0.1:8081/v1/intel/stix?minutes=60" \
  > honeypot-window.stix.json
```

```python
import httpx
from pathlib import Path

token = Path("secrets/read_token").read_text().strip()
bundle = httpx.get(
    "http://127.0.0.1:8081/v1/intel/stix",
    params={"minutes": 60, "min_severity": "medium"},
    headers={"Authorization": "Bearer " + token},
    timeout=10,
).json()
assert bundle["type"] == "bundle"
assert bundle["spec_version"] == "2.1"
```

MISP can ingest the JSON bundle through its STIX 2 import. OpenCTI can import
the same file or poll the authenticated endpoint from a trusted collector.
XSIAM and other TIPs that accept STIX 2.1 JSON can load the bundle as
indicators, observables and reports. Review TLP handling and the untrusted
observation marking before sharing outside the owner environment.

The export path never includes host filesystem locations, bearer tokens or
raw canary values. Treat every remaining string as untrusted evidence.

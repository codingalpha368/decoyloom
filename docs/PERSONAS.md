# Workspace personas and anti-fingerprinting

The public sensor presents an ordinary internal workspace. Operators can select a built-in persona and optionally override a few identity fields. The default remains **North Quay Workspace** so existing local demos, tests and documentation stay valid.

Persona selection, environment variable names and deception settings are never published on the visitor HTTP or MCP surface.

## Built-in personas

| Key | Public name | Role |
| --- | --- | --- |
| `north-quay` | North Quay Workspace `2.3.1` | Default planning and records workspace |
| `helios-grid` | Helios Grid Console `4.1.0` | Cloud and platform engineering workspace |
| `marlow-freight` | Marlow Freight Desk `3.6.2` | Logistics and supply-chain operations workspace |

Each persona includes a consistent service name, version, `Server` banner, model identifier, onboarding document, project catalog, document corpus, literal attachments, export records, service accounts, integrations, audit logs, OpenAPI copy, discovery documents, landing page and MCP instructions, tools, resources and prompts.

`north-quay` preserves the original North Quay strings, identifiers, attachments and credential prefixes. The other personas use their own project names, file catalogs, model IDs, revision prefixes and credential prefixes for service tokens, API keys, webhook secrets and service-account tokens. They do not reuse North Quay branding.

## Configuration

Set these on the sensor and ingress processes. Control should use the same `DECOY_PERSONA` so investigation helpers recognise the active document catalog.

| Variable | Default | Purpose |
| --- | --- | --- |
| `DECOY_PERSONA` | `north-quay` | Built-in persona key |
| `DECOY_SERVICE_NAME` | unset | Optional public service name override |
| `DECOY_SERVICE_VERSION` | unset | Optional public version override |
| `DECOY_SERVER_BANNER` | unset | Optional `Server` header override |
| `DECOY_MODEL_ID` | unset | Optional assistant model identifier override |
| `DECOY_LATENCY_MS` | `0` for `local`, `80` otherwise | Base public response delay |
| `DECOY_LATENCY_JITTER_MS` | `0` for `local`, `40` otherwise | Symmetric jitter around the base delay |

Unknown persona keys are rejected. Banner overrides must be 1 to 80 ASCII header characters and must not contain CR, LF or other control characters. Service names, versions and model IDs have the same class of length and character limits. Latency and jitter must be integers from 0 to 2000 milliseconds.

If `DECOY_SERVICE_VERSION` is set and `DECOY_SERVER_BANNER` is not, a banner that ends with the persona version is updated to the new version.

Example:

```bash
DECOY_PERSONA=helios-grid
DECOY_LATENCY_MS=80
DECOY_LATENCY_JITTER_MS=40
```

Keep `local` profile latency and jitter at `0` for unit tests and CI. For `lan` or `internet` profiles, `80` ms base delay with `40` ms jitter is a reasonable starting point. The applied delay is `base + uniform(-jitter, +jitter)`, clamped to 0–2000 ms, and uses non-blocking `asyncio.sleep`. Internal `/healthz` and `/internal/` paths skip the delay.

## Anti-fingerprinting notes

The public surface is audited against common anti-honeypot scanner checks:

* Visitor HTTP bodies, MCP descriptions, OpenAPI text, discovery documents and error payloads avoid internal product terms such as honeypot, decoy, canary and trap.
* Every public HTTP response, including 404, 405, 422 and discovery documents, carries the persona `Server` banner. Framework banners such as `uvicorn` are stripped when the application controls the response.
* OpenAPI and model-catalog copy uses ordinary workspace wording.
* Error handlers return the same workspace JSON shape for missing routes, rejected methods and invalid bodies.
* Attachment downloads remain literal in-memory files. Visitor input never selects a host path, command or outbound request.

These measures reduce static tells. They do not make the service indistinguishable from a production system, and they do not prove that a caller is an AI agent.

Internal sensor `/healthz` may include the active persona key for operators. Public ingress `/healthz` continues to return only `{"status":"ok"}`.

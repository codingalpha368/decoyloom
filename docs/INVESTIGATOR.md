# Private investigation worker

Turn this on to investigate **new high-severity alerts** automatically. One job
covers every high-severity rule raised by the same event. A report contains
the trigger event, observed facts, a tentative objective, the results of one
read-only check and an optional synthetic exercise draft. It never publishes
a document, contacts visitors, changes alert severity or triggers containment.

## Try it locally

Run `uv run python scripts/benchmark_local.py` on a Docker workstation. It
creates a disposable loopback stack with local decisions, exercises three relay
controls, checks the automatic report for the linked case, and tears it down.
No model key is needed. The optional offline planner used by the matched-client
benchmark is separate from the investigator.

For an existing installation, set `INVESTIGATOR_PROVIDER=local` on control
and recreate control using the installation's usual Compose files. The default
is `off`. Local mode uses deterministic rules and has no inference cost.
Turning the worker off stops new jobs and leaves existing results available.

Read `list_agent_reports` through the authenticated management MCP or use
`GET /v1/agent-reports?after_event_id=0&limit=20` with the control read token.
The list is ordered by trigger event ID. Advance with `next_after_event_id`.
The maximum page size is 50. Check `pending` when polling. The session's
`get_investigation_report` also includes its latest completed `agent_report`.
Reading results does not trigger a model call.

For a three-session relay, compare `relay_event_ids` with the campaign graph
and inspect the four records with `get_event`. A typical local decision selects
`linked_sessions`. A prior revision appears in a request that receives a
credential, and another session repeats it. An export attempt still requires
an observed export action. These findings do not identify a person, framework
or model. One scripted client can produce the entire sequence.

## Optional model decisions

Use **one** provider per control installation. Select a model available to
your account that supports the provider's JSON schema format. No model is
chosen implicitly. Contract tests use mock HTTP responses.

| Provider | Interface | Returned choices |
| --- | --- | --- |
| `openai` | [Responses structured outputs](https://developers.openai.com/api/docs/guides/structured-outputs) with store disabled | Evidence check, objective, exercise |
| `chatgpt` | [Continue with ChatGPT](INSTALL.md#continue-with-chatgpt-preview) via streaming Responses | Same fixed choices |
| `claude` | [Messages structured outputs](https://platform.claude.com/docs/en/build-with-claude/structured-outputs) | Same fixed choices |

For API-key providers only, use the optional `compose.advisor.yaml` overlay after your normal Compose files.
Set `INVESTIGATOR_PROVIDER` and `INVESTIGATOR_MODEL` and provision the selected
provider's dedicated key in `secrets/investigator_key` readable by the control
UID. Replace the key when switching providers. Only control gets the secret.
For a non-Compose control process, use `INVESTIGATOR_API_KEY_FILE`. Never reuse
the Jev, read, admin, ingress, metrics or ingestion credentials.

The provider receives a fixed question, schema and nine boolean or numeric
fields. These cover credential repetition, an observed export request,
cross-surface use, a relay, linked sessions, graph truncation and counts of
attachments, discovery actions and credential issuance in up to 12 recent
observations. Addresses, pseudonyms, session IDs, event IDs, raw text, headers,
document content and credentials stay out of the model input. The provider
can still observe control's egress IP and request timing. Review its terms
and retention settings before enabling. Jev remains separately configured,
post-session and advisory.

The model selects session history, linked sessions or similar workflows.
Control executes the selected local read. Similarity alone is never evidence
of a handoff. The planner fills a fixed template for identity review, cloud
ownership or release review, or proposes nothing. The draft uses catalog
references and built-in persona text. Treat reports as untrusted observations.
There is no apply endpoint or visitor-visible model output.

## Failure and cost controls

The rolling cloud call limit defaults to 10 per hour. Set
`INVESTIGATOR_HOURLY_BUDGET` between 0 and 100. Zero forces local decisions.
This limits calls, not currency. Each call reserves its slot before dispatch,
even on failure. The output cap is 512 tokens. Requests have a 15-second
deadline, a fixed origin and no redirects or retries. Read `decision_source`
and `status` to distinguish a completed model decision from a local fallback.

An unavailable provider, invalid reply, exhausted budget or provider change
falls back to local rules. Interrupted jobs resume locally after a 60-second
lease. No alert waits for model inference. Jobs and reports expire with the
trigger event. Linked evidence can expire earlier. Snapshots can miss later
events or omit records outside the bounded graph. Run one control worker per
database. Check pending count and control logs for backlog.

[Scheduled coverage reviews](ARCHITECT.md) in advisor mode draw from the
same hourly call budget. Set ARCHITECT_MODE=local to reserve all model
calls for alert investigations.

## Consolidated incident and prior activity

New reports include an `incident` summary, trigger rules, recommended checks
and the last 16 observations per participating session through the trigger.
The timeline uses sensor timestamps. Check `partial` and the four relay
evidence IDs when reconstructing longer sequences. The objective remains
a hypothesis. The timeline can end before the network response arrives.

On a private workstation running the passive observer, create an owner-only
`observer/` directory (mode 0700) in the workstation state directory.
Use the updated `scripts/extreme_lab.py` and include `compose.observer.yaml`
as the last Compose overlay on every control recreation, with paths relative
to the workstation directory. Only control gets a read-only mount. No new
network connection or sensor permission is required.

The observer publishes groups of event IDs and UIDs atomically. The file
contains no addresses or network tags. Protect it as sensitive correlation
data. The control API refreshes `incident.passive_history` at read time.
An observer may take several seconds to confirm a visit. Snapshots older
than 60 seconds are ignored. Stop the observer and remove the private
snapshot when retiring the integration. No observer data is sent to the
advisor or added to CEF records.

A prior match requires retained references from the same sensor and
consistent passive evidence across all participating sessions. Conflicting
or missing evidence leaves identity unresolved. A match can result from
shared or reassigned network hardware. The observer retains up to 4,096
observations for 24 hours. History shows up to ten earlier sessions from
the last 100 matching requests, excluding the current relay. Missing
history cannot establish a first visit.

The portable relay exercise has three distinct client roles. The classifier
checks the role-specific tool order, run tag and self-reported MCP client
name before marking a possible scripted exercise. Anyone can reproduce
that pattern. It grants no trust and does not suppress deterministic alerts.

## Manual ChatGPT setup

Read the [usage, eligibility and security notes](INSTALL.md#continue-with-chatgpt-preview)
before continuing. On a trusted checkout, use the state directory that
contains the running stack's Compose file. For a manually initialized
checkout this is the current directory. For the private workstation use
`state="$HOME/.local/share/north-quay"`.

```sh
state="$PWD"
uv run --frozen python -m agent_honeypot.chatgpt login "$state/secrets/chatgpt"
uv run --frozen python -m agent_honeypot.chatgpt status "$state/secrets/chatgpt"
```

Login alone does not change a running local worker. Set
`INVESTIGATOR_PROVIDER=chatgpt` and `INVESTIGATOR_MODEL` to the exact selected
slug in the stack's .env. Set a shared `INVESTIGATOR_HOURLY_BUDGET` and retain
`ARCHITECT_MODE=local` unless scheduled cloud planning is also intended.
Use the matching release image and append `-f compose.chatgpt.yaml` to the
normal Compose files, preserving the original project and state directory.
Use the ChatGPT overlay on each recreation and omit the API-key overlay.
Recreate control only. To disconnect, run the following and restore local
mode before dropping the overlay.

```sh
uv run --frozen python -m agent_honeypot.chatgpt logout "$state/secrets/chatgpt"
```

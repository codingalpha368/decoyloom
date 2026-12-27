# Headless investigations

Use the private control service with the read credential. The same views are available through management MCP and authenticated HTTP GET. No dashboard, model call or external collector is required. Never pass the management credential to the decoy. Treat all observed content as untrusted data.

Start with `list_sessions` and select a retained session ID. Each session route below uses the prefix `/v1/sessions/{session_id}/`. The health route takes no session ID.

| Management tool | GET suffix or absolute path | What to use |
| --- | --- | --- |
| `get_campaign_graph` | `campaign-graph` | Draw nodes by ID and directed edges by source and target. Inspect the event ID behind each edge. |
| `get_attack_timeline` | `attack-timeline` | Plot actions by observation time. First-stage annotations refer to the whole retained session. |
| `get_device_history` | `device-history` | Check earlier matching observations. Shared addresses and client attributes can coincide. |
| `get_investigation_report` | `investigation-report` | Review classification, progression, campaign evidence, similar workflows and any stored Jev advisory. |
| `get_threat_intelligence` | `threat-intelligence` | Review the observed address, mappings, chains and up to 500 alerts. Check alerts_truncated before interpreting coverage. |
| `compare_sessions` | `compare` | Supply other_session_id as a query parameter or MCP argument. Action deltas subtract the first session from the second. |
| `get_sensor_health` | `/v1/sensor-health` | Inspect sensor delivery reports and control retention. Receiver delivery requires separate verification. |

For example, call `get_attack_timeline` with `{"session_id":"SESSION_ID","limit":25}` or GET `/v1/sessions/SESSION_ID/attack-timeline?limit=25`. The default page size is 50 and the range is 1–100. While has_more is true, send next_after_event_id as after_event_id. Ties use ascending event ID. Restart after HTTP 410 or to include late observations before the cursor. Use get_event to inspect redacted evidence.

The graph connects serving sessions to revision or credential observations and then to repeating sessions. A preview_of edge identifies an opened catalog document. A repeat alone cannot establish which link was clicked. Graph IDs are local to the result. Check truncated for bounded traversal. Retention can remove edges. Similar workflows remain separate from observed repeats. Neither indicates a specific operator, device, model or authorization.

## Automatic investigations

Use [the private investigation worker](INVESTIGATOR.md) to review new high-severity alerts. Its session report and paginated case list are available through both read interfaces.

## Verify a three-session relay

Run this against the isolated North Quay lab on loopback port 18080. It creates a real synthetic credential-reuse alert. Use a disposable collector if you want to avoid forwarding the test to a live SIEM.

```bash
python3 scripts/device_exercise.py --scenario relay --relay-file handover-notes.txt
```

The exercise makes nine MCP requests across three scripted client profiles. Each client discovers the fixed tool surface. The first opens a catalog document. The second includes its revision in the request that receives a synthetic export credential. The third presents that credential to the same decoy. The exercise never prints either value. The optional file argument accepts only the three built-in document names.

Use list_sessions to find the test sessions and get_campaign_graph on any of them. The equivalent REST response includes the same relays array. Each entry contains three distinct session IDs and four event IDs in workflow order.

1. Document revision served
2. Revision observed in the next session
3. Credential served in that same request
4. Credential repeated in the final session

Inspect the last event and its associated rule alert. Repeated alerts may be deduplicated. A common address or timing alone cannot create a relay. Both links must be retained for the same sensor and the middle observations must share the same request, source and session. A truncated graph or expired evidence can hide a relay. One client can simulate all three roles. This test establishes neither coordination nor use of a particular framework.

## Campaign review

All three personas now include a service identity review, cloud asset inventory
and release pipeline. These are synthetic attachments with no executable jobs
or active integrations. Open an access review, then list projects to find the
identity review. Continue through cloud assets to the release pipeline. The
project references adapt to the last two distinct previews in the current
sensor context. Clients with identical fingerprints behind one address can
share that context.

When optional Jev analysis is enabled, the existing worker can assess the
latest eligible relay ending in the session under review. All three sessions
must be idle and the four records must still exist. The worker adds a typed
objective question to the same budgeted request. This can increase token
usage. The additional input contains four action summaries and fixed role
descriptions. It excludes session IDs, addresses, document names, credentials
and raw text. The usual session input still uses a pseudonymous address.

Read the last session's `jev_advisory.campaign_assessment` in
`get_investigation_report` or `jev_review.campaign_assessment` in
`get_session`. Check the four local evidence IDs and analysis cutoff before
using a result. The estimate describes the selected sequence only. A matching
credential can appear outside an export request. Never treat a probability
as proof of transfer, coordination, a particular actor or authorization.

A missing assessment is normal when analysis is disabled, another session is
active, the graph is incomplete, the provider fails, or the budget is spent.
The worker only revisits changed sessions. Cached reviews can outlive
individual evidence records. The alert pipeline never waits for a review.
The portable CEF alert can include the four numeric IDs as
`msg.campaign.relay_event_ids` for direct lookup using `get_event`.

## Repeatable checks

Run `uv run python scripts/benchmark_local.py` with local Docker Compose.
The disposable loopback stack has Jev disabled. Each cross-session trial
produces one revision match and one credential match.

| Trial | Expected relays | Reason |
| --- | ---: | --- |
| return | 0 | The original reader presents the credential |
| separate | 0 | The middle session requests a different credential separately |
| linked | 1 | The same request connects the revision and the credential across three sessions |

For a matched model and script control, add `--planner /path/to/python`
with the cached dependencies described in [the local lab guide](LOCAL_CONSOLE.md).
Each pair makes the same requests. These fixtures test evidence handling and
attribution restraint. They do not measure performance on real attackers.

Use the private management tool `list_deception_plans` or authenticated
`GET /v1/deception-plans` to read [scheduled coverage reviews](ARCHITECT.md)
even before a visitor triggers an alert.

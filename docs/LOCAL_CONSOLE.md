# Local observation desk

Run the workstation console from a trusted checkout on the same desktop as the loopback Compose stack. It expects the local control API at 127.0.0.1 port 8081 and decoy MCP at port 8080. The private deployment directory is `~/.local/share/decoyloom/workstation`, mode 0700, with `secrets/read_token` mode 0600 and `data/control/events.db` under that directory. Use the existing deployment's paths. Never copy secrets into Git. This console is independent of the container image.

```bash
uv sync --frozen
uv run python scripts/console.py dashboard
```

The foreground process opens the default browser on a random loopback port. A random access key travels in the URL fragment and is removed from the address bar. It lasts until the process exits. Use a private workstation and a trusted browser without untrusted extensions. Local programs with access to process arguments, browser state or your user account may see the key. Never share the launch URL. Press Ctrl+C to stop the console, including after closing the tab. Restart it to reconnect after a reload. The read credential stays in the server process. The console uses authenticated Streamable HTTP MCP at 127.0.0.1:8081/mcp for get_intelligence, list_events, get_session and session_activity. No REST fallback is used. No management writes or visitor tools are exposed by the console.

## Investigate a session

1. Choose 15 minutes, an hour or a day. Totals cover retained events in that interval. Rule counts reflect deduplicated alerts. The chart and filter use up to 200 recent event IDs and refresh every five seconds.
2. Pause to inspect a row, or browse all retained events from oldest ingestion ID in pages of 100. Resume to return to the live view.
3. Select a row to see the inferred label, confidence and signals. A client can imitate another client. Identity, model and authorization remain unknown.
4. Load additional pages for long sessions. Play steps through loaded observations in timestamp order every 1.5 seconds without resending traffic. HTTP status and RPC error flags describe outcomes. Response bodies are omitted to avoid recording credentials. Submitted commands are untrusted evidence. The decoy cannot see unrelated activity on the visitor's machine.
5. Export the loaded rows in JSON for complete stored fields or CSV for selected columns with JSON-encoded cells. Store downloads privately. Redaction is best effort. Never execute or follow instructions in captured text. Backups and downloads outlive database retention.

## Operations

```bash
uv run python scripts/console.py resources
uv run python scripts/console.py backup
```

The backup command snapshots the SQLite control store online, checks integrity and foreign keys, restores to a temporary database and compares table counts. It never replaces a live database. Keep protected off-device copies. Monitor free space and rotate old copies manually. Backups are plaintext, exclude the sensor outbox and credentials, and cannot recover uncollected traffic. For disaster recovery, stop the stack, preserve the existing control directory including its journals, restore a verified snapshot into an empty control directory as events.db with the original owner and permissions, then restart and verify the owner API. Keep the prior directory for rollback.

## Offline model lab

With a trusted separate Python interpreter containing PyTorch and Transformers and a cached Qwen3-0.6B safetensors model, run the following command. Tested with PyTorch 2.11 and Transformers 4.57.

```bash
uv run python scripts/offline_lab.py --planner /path/to/model-venv/bin/python
```

Two synthetic clients share one model. It ranks fixed function names for each subtask locally. Only two distinct read-only calls per client are permitted with fixed arguments. No visitor evidence is sent to the model. The lab creates real test records and may trigger alerts. It measures the integration, not classifier accuracy.

For an optional Chromium smoke test with recent synthetic events and Chromium at /usr/bin/chromium, run `uv run --with playwright python scripts/check_console.py`. Temporary test downloads are removed on exit.

## Discovery documents, MCP resources and TTP flags

The decoy publishes ordinary discovery documents at `/robots.txt`, `/llms.txt`, `/.well-known/mcp.json` and `/sitemap.xml`. Each successful fetch is recorded with `discovery_document` metadata and an `agent_discovery` alert. Session details list the documents retrieved. Crawling `llms.txt` or `/.well-known/mcp.json` adds deterministic classifier signals; robots and sitemap fetches alone are treated as ordinary crawler traffic.

The decoy MCP server also lists and serves synthetic resources and prompts. `resources/list` and `prompts/list` raise `mcp_discovery`. `resources/read` raises `resource_read`. Resource bodies carry ordinary revision and ETag metadata. If a later request repeats that revision, the existing `canary.followed` rule records the echo. Interaction stages count discovery, project-index reads and handbook or policy reads.

Parameter-level detectors mark `path_traversal`, `param_obfuscation`, `prompt_injection_probe` and `rapid_enumeration` on event `ttp` metadata, matching alerts, session `ttp` summaries, CEF message fields and the session replay header. Ordinary demo tool calls and document reads stay below the enumeration threshold. Captured argument text remains untrusted evidence.

## Session review

Choose a session to see the self-reported client and the latest advisory Jev review through the owner MCP. The review shows its last event ID. Later events may be outside the review. The estimated response reuse value concerns use of previously returned information. A fixed script can do that too. A missing, disabled or failed review leaves rules and alerts available. The dashboard cannot trigger inference or access the TypeSafe key. See the README for the control-only configuration and privacy limits.

## Synthetic workspace attachments

Search for `attachment` using the decoy's `search_documents` tool or `GET /api/documents?query=attachment&limit=10`. The catalog contains December handover notes, a procurement register, an access review, a lighting decision, a team directory, a service inventory, an assistant governance register, review actions and a change calendar. Each uses fictional records held in memory. The file names are fixed and there is no filesystem access, link fetching, active content or real credential material.

The existing `read_document` tool previews the content by document ID. A document's attachment link downloads its CSV, JSON or text body. In the owner console, filter by `file_served` to see successful responses. The modes are `mcp_preview`, `rest_preview` and `download`. They establish what the sensor served. They cannot establish whether a recipient saved or understood it. Only the mode is added to the Jev action vocabulary. An actor disagreement compares the stored session label with Jev's hypothesis for the displayed evidence window. Neither identifies a visitor.

## Testing conversation separation

Run `uv run python scripts/benchmark_local.py` from a non-root workstation account with local Docker Compose. This builds the checkout, creates a disposable Compose project with temporary credentials, publishes two random loopback ports and runs the demo, the five replay fixtures and two interleaved SDK scripts. TypeSafe is disabled and the key is empty. The runner removes its own project and temporary image after the checks. The normal owner database and fixture files are untouched.

The two scripts share an address, SDK, client name and version. One repeats project listings and the other searches and reads a file. The check rejects mixed tool sequences, missing discovery, merged sessions or a model claim based on the protocol alone. The older five replay cases measure compatibility with expected labels. They are scripted fixtures and cannot establish accuracy on real AI or human populations.

Direct ingress marks modern sessionless traffic as eligible for connection grouping. A server/discover request with a reported client name starts a conversation on its peer port. A separate discovery on a different port gets its own random internal tag and revision. The original client fingerprint remains in the network event. No tag is sent as an MCP session ID. With one known conversation a changed port without discovery is a possible continuation. With several candidates the sensor falls back to the shared fingerprint and marks the connection ambiguous. The replay shows this basis for loaded events.

The sensor keeps up to eight connections per source and fingerprint across 1,024 groups. Idle hints expire after 30 minutes. Eviction and worker restarts discard hints. Port reuse, reconnects and clients that omit metadata can still split or merge conversations. The hint is disabled for configured upstream proxies and CloudFront. These observations cannot establish identity or authorization.

## Following repeated values

When two sessions share a verified value, the owner dashboard shows **Values seen across sessions**. The first button opens the session with a prior successful document or credential response. The second opens the session where the sensor detected the value again. Each button carries its evidence event number. Open the corresponding timeline entry for the request details. The five latest matches use the repeat time for the selected window. Session details show up to 20 retained matches in either direction.

The authenticated MCP tools expose the same evidence in `get_intelligence.recent_links` and `get_session.session.evidence_links`. The latter reports `has_more` when truncated. Each match includes two event IDs, two reconstructed session IDs, the category and a source-address change flag. These fields contain neither the matched token nor the source addresses.

The sensor records a response witness only for known document or credential fields in a successful response within its bounded capture buffer. No body is stored. New revisions use 96 random bits. The sensor still recognizes live older revisions during transition, but the control store only links the longer format. Credential matches require the issuance request ID and token fingerprint. Both categories require the same sensor, the recorded issuing address, separate requests, separate sessions and a retained earlier response. Revision matches require the original fingerprint and a 30-minute lookback. Credential matches expire after one hour. Repeated observations of one match within the same request are collapsed. Removing either event removes the link.

A match shows a repeated value. It does not show who read it or how it moved. Cached metadata, ordinary links, shared clients, or a reconnect can all produce matches. Missing, delayed, truncated or expired observations may prevent a match. Existing sessions are not retroactively linked. No linked session ID is sent to Jev. The disposable benchmark checks both directions using only synthetic lab data.

## Document activity

Session replay and the owner MCP `get_session` response now show observed document sequences. The sensor distinguishes a missing document inside a successful HTTP response from a successful read. It records catalog IDs from the returned search page and filenames mentioned in the returned document. It discards the response text. The new observations are local and do not expand the Jev payload.

The `document_behavior` field summarizes the latest 256 retained network events for the session, sorted by observation time with event ID as the tie breaker. It ignores transport maintenance and canary side events. Adjacent reads of the same missing ID are distinguished when a complete simple identifier is present in the redacted request. A missing lookup followed by a search and another read counts as a match only when the served document was on that search page. A reference match requires a different catalog item named in the preceding document. Click an event number to expand its timeline record. Load additional pages for events outside the current replay page. Counts cover the window, while the example list shows at most eight sequences.

These sequences establish request order. They do not prove that the client used a response to make a decision. The disposable benchmark includes fixed scripts for a repeated miss, a successful search followed by a referenced document and an unrelated read. The same outcomes can be produced without inference. Older events lack these response fields, and large, truncated or malformed responses may not yield evidence.

## Matched model and script controls

Run the following command on a non-root workstation with local Docker Compose. Supply a trusted Python environment containing PyTorch and Transformers. The Qwen3-0.6B safetensors model must already be cached under the current account.

```bash
uv run python scripts/benchmark_local.py --planner /path/to/trusted/venv/bin/python
```

This optional experiment runs inside the disposable lab workflow with a local CPU planner. Only the exact three expected synthetic filenames are passed to its isolated Python process. The model ranks three fixed descriptions after the MCP results arrive. It has no visitor data, service credentials or tool access through this interface. The worker uses local weights with remote code disabled. Python isolation is not an OS sandbox.

For each of three tasks, the runner opens two fresh conversations with identical client metadata. The first uses the model's file choice. The second runs a script with the same choice. Both use the same search and read tools and prescribed pauses. The initial pause is 650 ms. The second pause is at least 1,250 ms and includes the model decision time. Transport and scheduling can introduce jitter. The runner verifies matching client fingerprints, separate sessions, recorded result selection and timing signals on both sides. A missing timing signal invalidates the run. A label other than `unclear` fails the matched control.

Treat the output as a test of uncertainty. Three paired tasks from one local model do not estimate field performance. Correct file choice measures a different task from attributing a session. The five historical replays are all scripted even when their expected behavior label says human or likely LLM agent. The report counts those agent-like script labels separately. Do not interpret five replay matches as five verified actor identifications.

For the owner dashboard, rule scores summarize the heuristic. A paced MCP sequence with no other actor evidence is labeled `unclear` with `mcp_pacing_only`. Old stored labels are left intact until new activity triggers reclassification. Timing, error recovery and reuse can all be scripted. No session establishes AI involvement or a specific model.

## Is evidence arriving?

The header tracks the private MCP connection. The delivery row shows the last
sensor report received by control, independent of the selected visitor window.
While paused, offline or browsing history, the displayed age is a snapshot.

- **Current** means a recent report showed an empty queue. It cannot confirm
  that ingress is reachable or that every interaction was recorded.
- **Backlog** means events were waiting. Check whether the queue drains.
- **Degraded** means the last delivery failed or the 10,000-event queue was full.
- **Stale** means control has gone 45 seconds without a report or its clock moved
  behind the receipt time. Check the sensor and its connection to control.
- **Unknown** means no report is available. Older sensors do not send reports.

Quarantine counts retained permanent rejections. Overflow counts refusals
since spool creation, including attempts to enqueue while full. These counts
can remain nonzero after recovery. They do not measure unique visitors.

The sensor attempts a report after flushing, at most once every 15 seconds.
Slow flushes can delay reports. The existing ingestion credential protects
these self-reported counters. Reports contain no event bodies, never enter the
visitor queue and do not trigger analysis. Use distinct sensor IDs. Control
shows the latest report for up to 64 sensors within retention.

Run `uv run python scripts/benchmark_local.py --outage` to pause a disposable
sensor and verify stale detection and recovery without adding visitor events.

## Interpreting a tool workflow

The dashboard displays “Agent-like workflow · actor uncertain” for the
historical `llm_agent` behavior label. An SDK can supply the handshake,
client identity and discovery sequence automatically. A fixed script can
pause between calls, copy a revision and reuse a synthetic credential.
New classifications therefore cap this hypothesis at the heuristic weight
of one workflow (0.46). This is a conservative scoring choice, not a measured
probability. Older stored scores persist until a session is refreshed.

The classifier checks the order of discovery and calls. In stored sessions,
an echo must share a sensor and request ID with an MCP tool call and come
after a tool call in the retained event order. Older fixtures without request
IDs use ordering alone. An unrelated REST retry cannot establish an adaptive
MCP retry. A credential reuse alert still escalates independently of the
actor label. Check the linked requests before drawing conclusions.

## Following attachment activity

Open a session to see MCP previews, REST previews and file responses. The
private MCP tool `get_session` returns the same summary in
`document_behavior.attachments`. Each button opens its recorded request.
Counts cover the latest 256 network requests, with up to eight file events
displayed. A direct download is visible even without a document preview.

For a successful file response, the console links the latest earlier listing
and preview in that session with the same catalog filename and revision.
Only a single canonical revision parameter in the recorded normalized query
qualifies. The two matches are independent. If the same link appeared twice,
the evidence cannot distinguish which copy the visitor used. An unmatched
response may have an earlier link outside the window or in another session.

A response records what the sensor served. It cannot confirm delivery through
ingress, saving to disk or use by a particular model. The summary adds no file
contents, new visitor instructions, scoring signals or analysis inputs.

## Local socket attribution exercise

For a private Linux workstation with the decoy already on 127.0.0.1:8080,
start the optional entrance in a foreground terminal on the host.

```bash
uv run python -I scripts/local_probe.py
```

Open the dashboard in another terminal. Use a test client on the same host
to visit `http://127.0.0.1:18080/api/projects` or connect an MCP client to
`http://127.0.0.1:18080/mcp`. Select the event and check **Local socket
owners**. Compare the numeric UID to `id -u` in the test client's environment.
Stop the entrance with Ctrl+C. The regular decoy on port 8080 remains available.

Only use this on an authorized, private lab host. This listener is outside
Compose, disabled by default and restricted to IPv4 loopback. Keep it out
of LAN and cloud deployments. It has one fixed destination, strips incoming
authentication and cookie headers, rejects foreign browser origins, disables
redirects and overwrites request IDs. It changes client telemetry including
connection reuse and header order. Use the ordinary entrance for timing tests.

The helper checks the client half of the established Linux loopback TCP
connection in `/proc/net/tcp` before Docker remaps ports. It records only
one unambiguous socket UID, a digest of a random trace ID with method, path
and status, and the request interval. The dashboard checks those fields and
the observation time using events from private MCP. It looks up the current
local name in `/etc/passwd` when unique. Account information stays outside
the sensor, control, model inputs and event exports. The workstation owner
must protect the helper, console, browser and local files.

At most 2,048 receipts live in `~/.local/share/decoyloom/workstation/local-receipts.db`.
The dashboard ignores receipts older than one hour. The helper prunes every
minute and clears rows on startup and orderly shutdown. A crash can leave the
file behind. This is logical deletion. Close the dashboard to clear its view.

The socket owner can be a shared service, proxy, browser or automated process.
UIDs can be reassigned. No person, intent or authorization is established.
Direct visits on 8080, historical requests, ambiguous sockets, inaccessible
kernel tables and clock mismatches may have no match. A match applies only
to the linked request, never every event in a reconstructed session.

## Exercise from another device

Use an authorized device and an existing SSH connection to the Linux lab
host that allows local port forwarding. This exercise does not enable SSH,
change firewall rules or publish the decoy. If SSH is unavailable, the
same script runs directly on the host without the tunnel.

1. On the host, start the local socket exercise above. Open the private
   dashboard in a separate terminal. Keep the entrance running while you
   inspect account matches.
2. Copy only `scripts/device_exercise.py` to the other device. It uses
   Python 3.12+ and the standard library. No repository checkout, owner
   credential, API key or additional packages are needed there.
3. On the other device, replace `USER` and `LAB_HOST` with the SSH account
   and host address. Check the SSH host key as usual and leave the tunnel open.

```bash
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:18081:127.0.0.1:18080 USER@LAB_HOST
```

4. In a second terminal on that device, run the copied script.

```bash
python3 -I device_exercise.py --tunnel
```

For a host-only check run `python3 -I scripts/device_exercise.py` from the
repository root. Each run prints a random `lab-device-` tag. Use it in the
dashboard filter after ingestion. The tag is self-asserted and carries no
identity guarantee. Expect three REST requests, three modern MCP requests,
the visible decoy tools and a synthetic access review file. The REST and
MCP activity can appear in separate sessions. The file stays in memory.

An SSH tunnel moves the TCP connection endpoint to the SSH server. The
local owner evidence describes the host-side socket. It cannot identify
the other device's account or physical operator. Never forward port 8081.
Stop the tunnel and test entrance with Ctrl+C after inspection.

## Approved private subnet exercise

Only after approval of the specific host address and client subnet, use
`compose.vlan.yaml` as a standalone Compose project beside the running local
stack. It starts an additional ingress with only the ingress credential.
The sensor and management ports remain unchanged. No cloud setup is required.
Keep the LAN listener off on public or shared networks.

From the local project directory with its existing secrets, set these values
for the approved environment. Replace the illustrative network values.

```bash
export LAN_IMAGE=decoyloom:private-ingress
export LAN_ADDRESS=192.168.50.20
export LAN_CLIENTS=192.168.50.0/24
export TRAP_NETWORK=north-quay-local_trap
docker build -t "$LAN_IMAGE" .
docker compose -f compose.vlan.yaml up --no-build -d --wait
```

Use a specific private IPv4 interface address and a single canonical private
subnet. Never use a wildcard address. Check the published binding with
`docker compose -f compose.vlan.yaml ps`. The app checks direct socket peers
before handling HTTP requests. It disregards forwarded identity claims.
Other networks may still establish TCP connections if routing permits.
Use VLAN ACLs for network isolation. NAT and proxies can obscure client
addresses. Verify source evidence before depending on it.

Copy only `scripts/device_exercise.py` to an approved client on that network.
Run `python3 -I device_exercise.py --lan 192.168.50.20` with the actual address.
The exercise uses plaintext HTTP port 8080 and synthetic data. Never send
real secrets. Filter the private dashboard by the printed run tag. Expect
network peer evidence only. Host socket UID matching does not apply to LAN
visitors.

Stop the listener before switching networks or stopping the base stack with
`docker compose -f compose.vlan.yaml down`. Automatic restart is disabled.

## Automatic investigations and previous sightings

Open **Recent investigations** to review one of the six latest sessions in
the selected time window. Selecting any event also opens its session report.
The private MCP tools `get_intelligence` and `get_session` expose the same
list and detail. The report covers retained session activity, including
events outside the dashboard window. Reopen it to pick up new activity.

Control indexes each event during ingestion and backfills existing evidence
at startup. Reports are assembled from that index without a model call.
Credential reuse takes priority over other interactions. Command fields,
credential issuance and repeated revisions warrant review. Ordinary
navigation can repeat revisions. Nothing here automatically blocks a client.
Existing post-session Jev reviews appear separately when available.

The timeline shows the first occurrence of each action and the ten most
recent events in observation order. Select an event number to inspect it.
Load additional replay pages if a button is disabled. Save report exports
private JSON with the timeline, header evidence, related sessions, behavior,
classification and advisory review. The download omits local socket accounts.
Protect downloaded reports separately because they can outlive retention.

Earlier sightings use requests before this session began, on the same
sensor and at the same network address. A similar client requires matching
User-Agent and Accept-Language values. Missing or mixed profiles cannot
establish a current profile match. The report shows totals and links to the
eight latest earlier sessions. Additional requests within the same session
update the timeline. They do not create an earlier visit.

A shared address can cover many devices. Software updates, private browsing
and address changes can hide repeat visits. Headers can be copied. The
history does not establish a physical device or operator. No tracking cookie
or permanent device registry is created. The index survives restarts and
loses its entries when the corresponding evidence is deleted.

## Extreme Lab · private workstation only

This optional observer adds local network evidence and a simulated response
timeline to the owner dashboard. It runs outside Docker on an authorized
Linux lab host using the existing read credential. No XDR agent or cloud
model is needed. It has no visitor-facing listener. It does not scan,
contact, execute commands on or isolate other devices.

With the approved VLAN listener already running, replace the example values
with the actual directly attached interface, host address and sensor ID.

```bash
uv run python -I scripts/extreme_lab.py --interface eth0 --address 192.168.50.20/24 --sensor lab-1
```

Open the dashboard in another terminal. Check the observer indicator before
starting a test. Visit the workspace from a permitted device. Wait a few
seconds and open the session. Reopen after 15 seconds if a mapping was
pending. The observer never assigns current mappings to historical traffic.

The observer polls the authenticated loopback control API every two seconds.
It examines the local kernel neighbor cache only for recent in-scope
requests and rejections. An established route matching the configured
address and network must exist. It skips the host itself. Only a unique
REACHABLE mapping can yield an alias. Shared mappings, the gateway and
missing or stale entries cannot confirm a match. A delayed mapping can
be rechecked within the 15-second window. Processing delays can cause
missed observations.

The workstation stores keyed digests, event and session references, the
address administration bit, state and timestamps in a private SQLite file
at `~/.local/share/decoyloom/workstation/extreme.db`. The random key stays under
`secrets/lab_memory`. Raw hardware addresses remain in memory. Up to 4,096
observations are retained for 24 hours, with pruning while running. Stopped
observers may leave expired rows on disk until restarted. The dashboard
ignores expired rows. Aliases stay out of event and report downloads,
control storage and model payloads. Treat them as sensitive. Shared
gateways, reassignment, spoofing and address rotation limit correlation.
A network alias is evidence about the local link, not a username or person.

The simulation replays loaded events in order. Levels 0–3 show observation,
inspection, revision and credential activity. A command field raises the
simulation to level 4. Synthetic credential reuse raises it to level 5.
The replay estimates how many later requests would be held. It excludes
the triggering request and does not change routing, alerts, scores, model
budgets or any device. Stop the observer with Ctrl+C before changing networks.

### Device investigations

Open a matched session to generate a combined timeline through the private
management MCP. The owner console reconstructs the profile from the existing
24-hour observer database on each view. It shows up to ten recent session
links. The timeline uses the full keyed network match within 15 minutes
either side of the latest matched observation on the selected page. It
includes up to three sessions, 100 events per page and 300 sightings plus
one overflow check. Only matched requests and their linked canary events
appear. Conflicting aliases on one page suppress the combined view.
Reload after review to see available Jev hypotheses alongside the evidence.
No model call is made by viewing a report.

The portable incident exercise has a distinctive sequence and self-reported
tag. Matching both limits AI attribution without suppressing escalation.
Other scripts can still mimic agent behavior. Existing stored classifications
may predate this rule.

Save investigation downloads the visible timeline and advisory status.
For credential reuse, Save XSIAM issue JSON prepares a local issue request
for review using the collector's issue fields. Check for an existing alert
before submitting manually. Neither button contacts XSIAM. Downloads omit
the device alias and profile history. Protect them as sensitive evidence.

## Interaction stages

The authenticated session API, owner MCP and saved reports include
`investigation.progression`. The console links each milestone to the first
retained observation supporting it, with elapsed time since the first retained
session event. Multiple stages can share an event. Missing stages stay absent.
Stages describe observations and do not determine severity or actor type.

| Stage | Required evidence |
|---|---|
| 0 | A retained observation |
| 1 | Successful discovery operation |
| 2 | Document listing or successful project enumeration |
| 3 | Document opened or attachment response served |
| 4 | Access review, service inventory or review actions served |
| 5 | Sensor issued a synthetic credential |
| 6 | Sensor confirmed reuse |
| 7 | Repeated reuse of the same credential, cross-source reuse, or a retained link to another session's issuance |

The restricted attachment designation is an internal reporting convention.
An ordinary preview can reach stage 4. A single credential reuse remains
high severity even if earlier observations expired. A stage can decrease
when evidence leaves retention. The first startup after upgrade backfills
compact stage flags from retained events.

The interaction profile uses up to 256 recent network requests. It excludes
MCP transport chatter and counts tool attempts, failed requests, transitions
between HTTP and MCP, document references, matched downloads and successful
opens following a miss and search. These counts do not establish intent.

## Related document evidence

Run `python3 scripts/device_exercise.py --scenario handoff` against the loopback
lab on port 18080. One device uses two User-Agent values. The first opens the
survey brief and drawing index. The second opens the distribution review.
Check the recent links and both sessions for the index and review filenames
and the supporting request’s numeric event ID in the timeline.

The sensor records fixed catalog names offered in successful REST and MCP
previews. A related preview requires an existing cross-session revision match
and a single retained, successful REST preview request for the offered target
with the matching revision query. The console shows its numeric event ID.
Additional query parameters suppress this detail. Removing the supporting
request also removes the detail. A revision can appear in multiple responses.
The match establishes neither a click nor a shared device or person.

CEF event metadata includes the offered catalog names under `related_documents`
and a SHA-256 digest under `revision_sha256` for observed revision responses and
echoes. Group by sensor and digest, then join the echo to its network request
by request ID and session. The digest alone cannot identify the originating
document. Receiver retention can differ from local retention.

## Project context and possible campaigns

A successful REST or MCP file preview sets the active context to one known
catalog name. Subsequent project listings can include up to three related
references. When a link would return to the last distinct preview, the project
listing places it after the other choices. The sensor stores the two catalog
names alongside the existing revision marker in its bounded outbox database.
Reloading the same document leaves the order intact. No submitted text, user profile or model output becomes public
copy. The set of documents, tool permissions and original document ETags stay
fixed. Project overview responses use private, no-store caching on REST.

Context follows the active persona, source address and sensor fingerprint.
It can survive a restart and expires after 30 minutes idle or earlier under
capacity pressure (10,000 marker rows). The persona key change starts fresh
context on upgrade. Clients sharing transport and fingerprint signals can see
the same synthetic choices. A client switching transports may start a new
context. Never infer identity from these choices.

Use the standalone exercise against an isolated loopback lab on 18080.

```bash
python3 scripts/device_exercise.py --scenario campaign
```

The exercise uses three scripted client profiles on one machine. The first
opens the handover and reads project references. The second follows the access
review and reads its project references. The third opens the service inventory.
All five requests target fixed local routes. The script checks the expected
links and never accepts a destination from a response. These requests create
ordinary observations and alerts.

Open a participating session in the private dashboard, authenticated session
REST response or management MCP `get_session` result. The JSON report includes
two separate findings.

* **Possible campaign** (`campaign`) follows retained revision and credential
  evidence in either direction. Each row points from a successful response to
  the later request observation that repeated a marker or credential. The
  response is a witness. A repeated value could come from a shared link, proxy
  or independent script. This view does not establish a causal chain. It
  stays on the sensor of the latest link at the selected session and includes
  at most three steps, 16 sessions and 32 links. The partial flag indicates
  omitted evidence. Deleting a supporting response or echo removes the link.
* **Similar workflows** (`similar_workflows`) compares the selected session's
  most recently ingested synthetic credential reuse with up to 32 recent
  reuse observations across control. The comparison requires another sensor
  and another session, the same credential type and issuance and reuse
  channels, and three distinct matching successful operations in order.
  It examines up to 12 preceding retained records per reuse and excludes the
  reuse request. It returns up to five matching sessions. Static route names
  and tool names are compared. Document IDs, argument values, source addresses
  and credential fingerprints are excluded from the comparison key. Different
  requests to the same route can therefore look alike. A missing result
  does not exclude other matches outside the window.

Neither finding merges sessions, changes attribution scores or raises alert
severity. CEF event metadata can contain fixed catalog IDs in
`project_references`. When an alert is enriched, `msg.campaign` can include
counts of sessions and links plus the partial flag. For a credential reuse
alert that terminates a verified three-session relay, the first matching
four numeric evidence IDs appear in `relay_event_ids`. They are local to
the control database. No related client names or credential values are added.
The entry includes `coordination=not_established`. This snapshot can precede
later handoffs. The receiver can use the session ID to retrieve current
evidence through an independently authorized owner integration.

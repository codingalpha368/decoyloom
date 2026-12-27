# Passive XSIAM HTTP logs

For other SIEMs, see [Portable CEF receivers](CEF_RECEIVERS.md). Each receiver has independent delivery state.

Run this one-way shipper on the trusted Linux workstation. It reads the loopback
control API and optional local observer database. It never queries visitors,
the router, XDR inventory or Jev. It uses a dedicated collector token. The
older XSIAM issue bridge is independent. Avoid enabling both for the same
alerts unless duplicated workflows are intentional.

## Preview

Run `uv run python scripts/forward_http.py --after 0` from the repository.
For a single sensor, add `--destination IP --port 8080` to populate dst and dpt. Each invocation scans one batch of up to 50 alerts after the exclusive alert
ID. High and critical alerts are included. Add `--include-medium` to include
medium alerts. Preview does not read collector credentials or advance the
ledger. Protect terminal output as sensitive data.

## Configure the collector

Create a Custom HTTP based Collector for one CEF line per JSON logs envelope in XSIAM. Follow the
[Palo Alto Networks collector instructions](https://cortex.marketplace.pan.dev/marketplace/details/DockerAIGov/)
for the URL and raw collector token (the client adds Basic). Use a dedicated collector. The
accepted URL form is `https://api-TENANT.xdr.REGION.paloaltonetworks.com/logs/v1/event`
with lowercase host labels. Redirects and environment proxies are disabled.

Use the existing private workstation directory
`~/.local/share/decoyloom/workstation/secrets/`. Store the URL in `collector_url` and
the raw token in `collector_token`, one value per file with mode 0600.
Use a local secret manager or editor. Do not put keys in command arguments,
the repository or sensor configuration.

For first delivery, replace ALERT_ID with the last alert you want to exclude.
Using 0 includes retained history. Check the preview first.

```bash
uv run python scripts/forward_http.py --after ALERT_ID --send
```

## Continuous event and alert delivery

To send **all event kinds and all alert severities** pass both exclusive
starting IDs. Use the last event and alert already delivered. Preview without
`--send --follow` first. Do not start a second worker on the same ledger.

```bash
uv run python scripts/forward_http.py --events-after EVENT_ID --after ALERT_ID --send --follow
```

This sends one CEF record per HTTP POST. The poller checks every second
when caught up and drains pages of up to 50 records per stream while behind.
Delivery latency varies with queue depth, network and collector indexing.
Use `--destination IP --port PORT` only for a known fixed decoy address.
Omit the destination for mixed deployments.

Individual records preserve event time, kind, event ID, source tuple, sensor,
session, request identifier and selected redacted metadata. They omit raw
traffic and credentials. Use `cn2` and `deviceExternalId` to join an alert
to its triggering event, `cs1` for the session and event `cs4` for request
siblings. Earlier events may predate any alert. An event ID can appear on
both a sensor record and an alert. Use the unique `externalId` for each.
For example, query the collector dataset with the matching event ID.

```text
dataset = north_quay_decoyloom_raw
| filter cn2 = 123
| fields _time, cefDeviceEventClassId, externalId, cn1, cn2, cs1
```

For continuous operation on a Linux workstation, use a user service with
the absolute virtual environment Python and script paths, the same arguments,
`UMask=0077`, `NoNewPrivileges=yes`, `Restart=on-failure` and `RestartSec=20`.
User services may stop after logout. Check the user manager and sensor
availability separately. Keep the workstation online. Stop foreground runs
with Ctrl+C.

The independent `http-events.db` and `http-alerts.db` ledgers retain
delivery status and correlation identifiers. Monitor disk usage and back
up both files before replacing the collector or control database.
The saved cursor takes precedence even when initialized at zero. Filtered alerts advance
the cursor too. Keep the severity selection consistent. The private
`http-alerts.db` ledger records alert IDs, correlation IDs and delivery
state. Use one ledger per control database and collector. See the [recovery runbook](CEF_RECOVERY.md) for outages, retention gaps and ambiguous submissions. Check the correlation ID in XSIAM before deciding
whether to replay a failed batch. Ambiguous submissions block automatic
resends. HTTP success confirms transport only. Verify parsing and indexing
in the collector dataset.

## Correlation

Use `externalId` for deduplication and `rt`, `deviceExternalId`,
`src` and `spt` for time-bounded network joins. Corroborate
with endpoint process and login records before taking action. Source ports
may be missing or reflect a proxy. The log provides a bounded snapshot at
forwarding time. Later observations and advisory reviews are not resent.

The timeline holds up to 30 normalized actions. Local link matches can add
related session IDs and a capped 24-hour session count. Otherwise it uses
session events alone. Fingerprints, user-agent families, timing and exercise
patterns are hints. An exercise match never suppresses a rule. Treat all
visitor-derived fields as untrusted. Do not automate containment on a label.

No raw bodies, query strings, account names, device aliases, MAC addresses,
raw header values or credential material are included. IP addresses and
stable hashes remain sensitive. Apply tenant retention and access controls.

## Forwarding status and event details

The owner dashboard reads the two local ledgers. Each stream reports its
cursor, last successful HTTP acknowledgement and request duration. Poll
timestamps refresh at least every five seconds while idle. After 30 seconds
without a poll, check for a stale worker or a slow batch. A pending ambiguous
submission requires review. The event ID gap is a numeric difference, not
an exact queue depth. An HTTP acknowledgement does not verify indexing.
Older workers do not publish this heartbeat.

Individual CEF messages can include sensor HTTP version, response bytes,
sensor processing time, event sequence, MCP protocol date, recognized
capability names, known argument names and their redacted value types,
allowlisted synthetic document names, and synthetic credential fingerprints
for issuance and reuse. The sensor measures its own connection to ingress.
The original client protocol and end-to-end delay may differ. Alert messages
include observed stage and profile counts when available. Scope retention
for these fields as for other pseudonymous identifiers.

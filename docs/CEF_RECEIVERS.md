# CEF delivery to multiple SIEMs

The trusted workstation reads retained events and alerts from the loopback
control API. Each receiver runs in its own process with its own cursors.
The sensor never connects to a SIEM. Visitor data cannot set the destination.
The same redacted CEF record is used across transports.

| Receiver | Wire format | Success condition |
|---|---|---|
| Default XSIAM | One CEF line in the existing HTTPS JSON logs envelope | HTTP success and collector acknowledgement |
| Named HTTPS | One UTF-8 CEF line as a raw text/plain POST | HTTP 2xx |
| Named syslog | RFC 5424 over TLS, RFC 5425 octet-counted frames | Local TLS stream write and drain |

Confirm indexing and field extraction in each SIEM. A completed TLS write
does not confirm remote receipt. If you need acknowledged delivery, choose
an HTTPS receiver that acknowledges durable writes. These transports do
not assume a vendor-specific parser, field mapping or case API.

## Configure one receiver at a time

Omit `--receiver` for the [existing XSIAM integration](PASSIVE_HTTP.md).
For a named receiver, choose a lowercase name that starts with a letter
and contains up to 32 letters, digits, underscores or hyphens. Create a
private directory outside the repository. For example, for `archive` use
`~/.local/share/decoyloom/workstation/secrets/collectors/archive/` with mode 0700.
Place `receiver.toml` there with mode 0600. Set the actual destination
with your SIEM administrator. The examples below use reserved names.

For an HTTPS CEF input accepting a bearer token, use

```toml
url = "https://logs.example.org/ingest/cef"
bearer = true
```

Store only the raw token in a separate file named `bearer` in the same
directory with mode 0600. To use mutual TLS instead, omit `bearer` and
set `mutual_tls = true`. Do not reuse the console, sensor or XSIAM keys.

For TLS syslog using a private CA and client authentication, use

```toml
url = "syslog+tls://syslog.example.org:6514"
private_ca = true
mutual_tls = true
```

Both transports use hostname verification and the system trust store
by default. With `private_ca = true`, provide the receiver trust bundle
in `ca.pem`. With `mutual_tls = true`, provide the client chain in
`client.pem` and a private key in `client.key` with mode 0600. The worker
cannot prompt for a key passphrase. Keep each receiver's files separate.
No plaintext transports, redirects, environment proxies, URL credentials,
query strings or fragments are accepted. Use a dedicated authenticated
input and restrict workstation egress to authorized collectors.

## Start and verify

Preview the first retained batch locally. Preview reads control only and
does not validate the remote destination or advance delivery state.

```bash
uv run python scripts/forward_http.py --receiver archive --after 0 --events-after 0
```

Choose the last alert and event IDs to exclude. Zero includes retained
history, which can incur ingestion charges. Replace the example cursors
before sending. Run one process per receiver on a trusted host.

```bash
uv run python scripts/forward_http.py --receiver archive --after 120 --events-after 300 --send --follow
```

Use a separate process with another receiver name for additional SIEMs.
Use the default worker separately for XSIAM. Omit `--events-after` for
high and critical alerts only. The optional fixed `--destination` is the
decoy address to report, never a forwarding destination.

Compare `externalId` and `cn2` in each receiving dataset. Check the owner
dashboard for a fresh poll and per-stream cursor. Named ledgers are stored
below `~/.local/share/decoyloom/workstation/receivers/NAME/`. Keep a receiver name
bound to one URL. To change destinations, choose a new name and starting
cursors. Credential and certificate changes take effect after restart.
Back up the ledger before maintenance. The worker periodically prunes
accepted entries more than 10,000 IDs behind the cursor. Review pending
and ambiguous submissions at the receiver before retrying. Connection failures before transmission retry automatically in follow mode.
A retention gap or ambiguous delivery stops that worker. Other workers continue.
See the [recovery runbook](CEF_RECOVERY.md) for safe review and restart.

## CEF fields for typed credentials

Use the CEF signature ID (`deviceEventClassId` in Vector) for detection rules.
The `canary_reused` alert covers multiple credential types. Its display name
is now “Synthetic credential reused”. Existing rules that compare the old
display name need updating. Product and vendor fields remain stable across
workspace personas.

Parse the CEF extension first, then decode the `msg` field as JSON. For
`canary.issued` and `canary.reused` observations the fields below are at the
top level. For alerts they appear under `canary`. Missing values mean the
sensor did not establish the corresponding fact.

| Field | Meaning |
| --- | --- |
| `canary_id` | Synthetic credential fingerprint. Correlate within a sensor and the credential lifetime. |
| `canary_type` | One of `service_token`, `api_key`, `webhook_secret`, `service_account_token`. |
| `canary_scope` | Fixed scope for the known credential type. |
| `issued_surface`, `reuse_surface` | Recorded channel, one of `rest`, `mcp`, `model`. |
| `cross_surface`, `cross_source` | Whether the channel or source address changed. |
| `presented` | Whether request scanning observed presentation of the credential. |
| `issued_request` | Original issuance request ID, when recorded in the expected format. |

A linked observation does not establish a common device, operator or model.
The sender omits free-form credential actions and unrecognized scope values.
Request enrichment requires one matching request in the retained query window
with the same sensor, session, source address and request ID.

## Independent parser check

The standard tests exercise the synthetic records. With Docker available, also run the independent parser check.

```bash
CEF_VECTOR_TEST=1 uv run pytest -q tests/test_cef_interop.py
```

The check generates events through the synthetic sensor and authenticated
owner API for every built-in persona. A digest-pinned Vector container
decodes both plain CEF and the RFC 5424 message inside each octet-counted
syslog frame. The test compares decoded fields and checks for credential
and revision leakage. Docker may download the image. The parser runs
without network access or host mounts and receives synthetic input on stdin.
This checks parser compatibility. Confirm downstream indexing separately.

# CEF outage and recovery runbook

Each receiver runs a separate worker. Each worker tracks alerts and events
separately. The owner dashboard displays polling and delivery health from
the local ledgers. The control database holds the original evidence.
Recovery depends on that evidence remaining within its retention window.

## Automatic recovery

In follow mode a failure to establish a connection before transmission
backs off for 1, 2, 4, 8, 16, 32 and then 60 seconds between attempts.
A successful polling cycle resets the delay. The worker keeps verifying the
receiver certificate. Correct persistent certificate or endpoint failures.
Restart after changing receiver settings. A single batch invocation exits on
failure and resumes on the next invocation with the same ledger.

A saved cursor, including zero, takes precedence over starting offsets on
restart. Pointing a running worker at a higher offset cannot resolve a failed
delivery. Keep the receiver, control source, stream and severity settings
stable. A retention gap requires separate reconciliation against backups.
Do not reset or delete the ledger to bypass the gap.

## Review a stopped stream

A timeout after writing, HTTP error, invalid acknowledgement or interruption
during submission can leave the outcome unknown. The worker stops before
repeating it. A syslog write and drain does not confirm indexing. An HTTP
2xx response also cannot guarantee the receiving parser accepted the event.

1. Stop the affected worker, including any service restart policy. Other
   receiver workers can continue. Retain the ledger and the control evidence.
2. Run the inspection command on the trusted owner host. Choose `events` or
   `alerts` and replace `archive` with the receiver name. Omit `--receiver`
   for the default XSIAM worker.

```bash
uv run python scripts/cef_recovery.py events --receiver archive
```

3. Search the destination for the displayed `correlation_id` in the CEF
   `externalId` field. Allow for ingestion delay and confirm the receiver
   and record type. If the result is inconclusive, leave the record pending.
4. Only for `sending` or `needs_review`, choose one of the following
   actions using the exact current attempt ID. The command needs exclusive
   access and does not transmit a record.

If the receiver confirms receipt, mark just that record received.

```bash
uv run python scripts/cef_recovery.py events --receiver archive --attempt ATTEMPT_ID --decision received
```

If you confirmed the record was not accepted, authorize one new attempt.

```bash
uv run python scripts/cef_recovery.py events --receiver archive --attempt ATTEMPT_ID --decision retry
```

5. Restart the same worker. A retry regenerates the record from retained
   evidence with the same correlation ID. Some session context may have
   changed. Verify the destination count and the next cursor. A new uncertain
   attempt needs a new review. Decisions are recorded in the ledger's
   `decisions` table with UTC time, record ID, attempt ID and previous status.

The command does not apply to the separate XSIAM issue API integration.

## Stream continuity

The authenticated event and alert pages expose a separate random source ID
for each stream, its highest assigned ID and its highest deleted ID. SQLite
updates deletion history in the same transaction as expiry, including alert
deletions caused by event retention. These values apply to the whole stream,
even on filtered pages. They stay on the owner side.

A new CEF stream starting at zero begins with the records retained at its
first successful history check. Its ledger stores the preceding ID as the
baseline, even on an empty page. Later polls compare the saved cursor and
baseline with the highest deletion. Each receiver maintains its own ledgers.
An older control offers only the legacy cursor check until its first upgrade.
At upgrade, missing prefixes can be inferred, but previously deleted interior
rows and losses before the first baseline cannot always be reconstructed.

Check the dashboard or stop the receiver and use the inspection command above.
The continuity section reports the baseline, highest observed sequence, stop
reason and UTC detection time. The deletion ID is a boundary, not a count of
lost messages. A filtered alert stream can stop even if the missing alerts
would have been excluded by severity.

| Stop reason | Operator check |
| --- | --- |
| retention gap | Compare the cursor with archived evidence and the destination's external IDs. Account for expired records before resuming. |
| source changed | Verify the control endpoint and restore the original stream. A new database with overlapping IDs cannot resume the old ledger. |
| source rewound | Stop ingestion on the restored copy and reconcile the restore point with backups and the receiver before IDs are reused. |
| history unavailable | Check for a control downgrade or an incompatible response. Restore the history-capable control. |

A failed check stops the worker before submitting that page. If the worker
handles both streams, check both ledgers. Other receiver processes are
independent. The worker rechecks on restart and clears the warning if the
original stream again satisfies its saved boundaries. Stop automatic restarts
during reconciliation. The checks cannot detect a cloned database with
matching IDs or a rollback that has already caught up. They provide no
cryptographic integrity guarantee. Preserve the ledgers and backups. Never
use a delivery decision as a substitute for recovering missing evidence.

# External sensor preparation

This document prepares an isolated internet-facing sensor. It does **not**
authorize a public deployment. Keep the default loopback bindings. External collection requires
separate approval even after all checks pass.

The decoy remains a synthetic North Quay Workspace. It must not become an open
proxy, expose real credentials, or offer shell, filesystem, command-execution or
URL-fetch tools.

## Profiles

| Profile | Intended use | Default retention | Default decoy rate |
|---|---|---|---|
| `local` | Loopback development | 7 days | 120 requests/minute/source |
| `lan` | Dedicated lab VM or VLAN | 7 days | 60 requests/minute/source |
| `internet` | Isolated internet-facing sensor, after review | 3 days | 30 requests/minute/source |

Set `DEPLOYMENT_PROFILE` to select a profile. Explicit `RETENTION_DAYS`,
`MAX_EVENTS` and `RATE_PER_MINUTE` values override the profile defaults.

The Compose overlay `compose.internet.yaml` applies the internet profile. It
keeps the control API on loopback and leaves `SENSOR_BIND` at `127.0.0.1` unless
an operator changes it. Do not apply the overlay as part of ordinary local work.

```bash
# Preparation only. Do not publish this stack until the checklist is complete.
docker compose -f compose.yaml -f compose.internet.yaml config
```

## Privacy before optional JEV analysis

JEV remains optional and disabled by default. When it is enabled, visitor
addresses are pseudonymized with a local HMAC salt before any payload is sent to
TypeSafe. The default model stays pinned to `jev-1.16.0`.

* `init` writes `secrets/pseudonym_salt`.
* Control reads `PSEUDONYM_SALT_FILE`.
* The salt never leaves the collector host.
* Pseudonyms are stable for one deployment so sessions can still be grouped.
* Raw addresses remain in the local evidence store for the operator.

Pseudonymization is not complete anonymization. Request text can still contain
identifying details supplied by a visitor. Review what may leave the environment
before enabling JEV on an internet-facing sensor.

If JEV is unavailable, rule alerts and deterministic session labels continue.
Those labels are hypotheses such as `likely LLM agent`, with a confidence value
and the signals used. They do not identify a model, a person or authorization.

## Retention

Internet-profile defaults keep three days or 50,000 events, whichever bound is
reached first. Local evidence still needs disk encryption, restricted backups
and an owner-controlled deletion process. Idle databases are pruned on the next
ingested event.

## Hardening checklist

Complete this list before any internet-facing exposure:

1. Place the sensor on a dedicated host, VM or VLAN with no route to production
   administration, source control, password stores or internal APIs.
2. Expose only the decoy listener. For a later isolated sensor, terminate TLS
   on a dedicated proxy as described in [TLS_TERMINATION.md](TLS_TERMINATION.md).
   Keep SSH, the evidence API and management MCP off the public interface.
3. Keep control bound to loopback. Do not publish port 8081.
4. Confirm the sensor container still has an internal Docker network and no
   default route. Confirm ingress forwards only to the hard-coded sensor origin.
5. Generate fresh credentials and a fresh pseudonym salt. Do not reuse LAN lab
   secrets.
6. Set `ALLOWED_HOSTS` to the public DNS name and intended bind address only.
7. Keep JEV disabled until the TypeSafe data-handling review is done. If it is
   enabled, confirm payloads contain `anon_` source identifiers rather than raw
   visitor IPs.
8. Set retention to the internet-profile default or a shorter reviewed value.
9. Verify public `/healthz` returns only `{"status":"ok"}` and that `/internal/`
   paths are not reachable through ingress.
10. Replay a known scanner, a browser session and a lab MCP client. Confirm
    session labels, canary correlation and source-port capture before inviting
    unsolicited traffic.
11. Decide in advance who reviews high-severity canary reuse and how evidence is
    exported. Do not automate blocking from honeypot labels alone.
12. Keep a kill switch: unpublish the decoy port, stop Compose, and preserve the
    evidence volume.

This project does not change DNS, cloud security groups, host firewalls or
provider exposure settings automatically.

## Capacity and recovery

Use a dedicated Linux x86-64 VM running Docker Engine and Compose as the
reference platform. Record the release commit, image digest, host configuration
and effective Compose limits for each acceptance run.

| Service | CPU limit | Memory limit | PID limit |
| --- | ---: | ---: | ---: |
| Ingress | 0.5 | 128 MiB | 64 |
| Sensor | 0.5 | 256 MiB | 64 |
| Control | 1.0 | 512 MiB | 96 |

These are container ceilings. Size the VM from measured peak traffic, allowing
additional memory and CPU for Linux, Docker and operational monitoring.
Measure request latency, rejected requests, container restarts, delivery lag
and disk growth under representative synthetic load. Include the SQLite
write-ahead logs and the sensor spool in storage estimates.

Before accepting a release, use an isolated test instance to verify recovery.

1. Interrupt control briefly during synthetic traffic. Confirm delivery resumes
   and the backlog drains after recovery. The sensor returns HTTP 503 when
   its outbox reaches 10,000 pending events. Set an operational alert early
   enough for the on-call team to intervene.
2. Stop writes and back up the control and sensor data directories together.
   Protect backups under the evidence retention policy. Restore to a separate
   loopback instance with external integrations disabled.
3. Verify event IDs, session links and alert evidence after restore. Record the
   recovery time and any lost or duplicated events against the team's targets.
4. Rehearse rollback using the previous image and a compatible data snapshot.
   Record the decision owner and the conditions for suspending collection.

# Evidence store sizing

Run on a test volume with the same filesystem and storage limits as the intended
control host. The benchmark uses a temporary SQLite database under the current
directory. Use `--directory PATH` to choose another existing parent directory.
It generates synthetic data locally and makes no HTTP requests. It exercises
one writer with the normal store settings, indexes, alert rules and transactions.

```bash
uv run python scripts/benchmark_store.py --capacity 10000 --rollover 1000
uv run python scripts/benchmark_store.py --capacity 100000 --rollover 10000
```

Each simulated session has six requests and two credential events. The workload
rotates through 250 documentation addresses. Once the store reaches capacity,
each additional write evicts the oldest row. The script checks the retained
range, reopens the database, compares counts and checks foreign keys, SQLite
integrity and orphan sessions. It reports ten pairs of sequential intelligence reads after ingestion. Each
pair starts with a fresh aggregation followed by a repeat read. The read samples are too few to establish tail latency.

## Local measurements

One run per configuration on the same Linux workstation with Btrfs and
SQLite 3.53.1. The baseline uses commit `14073dd` with the same benchmark script.
Rollover measures writes after the database fills.

| Store | Capacity | Fill events/s | Rollover events/s | Rollover p95 ms | Logical bytes/event |
| --- | ---: | ---: | ---: | ---: | ---: |
| Baseline | 10,000 | 208.2 | 128.7 | 9.855 | 1,463 |
| Indexed | 10,000 | 300.9 | 273.6 | 5.659 | 1,593 |
| Indexed | 100,000 | 286.9 | 260.1 | 6.480 | 1,613 |

Median intelligence read time grew from 14.55 ms at 10,000 rows to 156.93 ms at
100,000 rows. The larger run retained 50,000 alerts and 12,500 sessions across a
restart. The isolated replay also ran during part of the larger fill.

## Dashboard reads

The intelligence summary keeps one private result in memory. A repeat read
can reuse it while the cutoff moves forward without excluding any observations.
A wider window, an expired observation, a database write or an open transaction
forces a fresh query. Sensor delivery health is evaluated on every read so a
quiet sensor can become stale without new traffic. The dashboard selects the
latest six distinct sessions before counting their in-window activity. It may
still read many index entries if a single session dominates the window.

In a follow-up run with the dashboard indexes and 10,000 retained rows,
the median fresh aggregation took 7.66 ms and the median repeat took 0.10 ms.
The preceding retention-only build took 14.55 ms. Rollover throughput in this
run was 241 events/s and logical storage rose to 1,709 bytes per retained row.
Expect frequent fresh queries during continuous ingestion. Compare runs on
your own storage before choosing a polling interval.

## Operational limits

The added indexes trade disk space for lower retention cost. Allow extra space
and startup time when opening an existing database for the first time while
SQLite builds indexes. Take a consistent backup before upgrading. Startup
reconciles orphan sessions. Later deletions check only the affected session.

Estimate the count-based retention window by dividing the event limit by the
observed incoming events per second. For example, 100,000 rows at 10 events/s
cover about 2 hours 47 minutes. A shorter age cutoff wins. Count requests and
side events separately. A receiver offline longer than the retained window may
miss evidence even if it reconnects successfully.

Size the volume using representative payloads. Include space for the WAL,
checkpoints, ingestion queue, forwarding ledgers, reports and backups. File
sizes are snapshots and can grow under sustained reads. The benchmark excludes
network transport, concurrent queries, retries, model analysis and SIEM delivery.
Measure those paths separately before setting service targets.

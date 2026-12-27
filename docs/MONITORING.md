# Private Prometheus monitoring

The optional control endpoint uses the existing loopback port 8081. The
sensor and ingress receive no monitoring credentials. No additional listener
or outbound integration is required. A monitoring token authorizes only
`GET /metrics`. Without the token configuration the route is disabled.

For a local Compose installation, generate a fresh secret once on the owner
host. Keep the existing control secrets unchanged. Run from the repository
root after initialization. The following commands prepare and check the
configuration without starting services.

```bash
(umask 077; set -C; openssl rand -hex 32 > secrets/metrics_token)
docker compose -f compose.yaml -f compose.metrics.yaml config --quiet
```

Include the same overlay on the next authorized local start. Ensure the
non-root control user can read the file. Give the local monitoring process
its own protected copy through your secret manager. For a native control
process use `METRICS_TOKEN_FILE`. Rotate both copies together.

A host-local Prometheus configuration can use the following job. Adjust the
credential file path. Keep the control API private. Container loopback is
local to that container, so a separate container cannot use this host-local
example without a private connection.

```yaml
scrape_configs:
  - job_name: agent-honeypot
    scrape_interval: 30s
    scrape_timeout: 5s
    metrics_path: /metrics
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/secrets/agent-honeypot
    static_configs:
      - targets: ["127.0.0.1:8081"]
```

Load [the example rules](../examples/prometheus/rules.yml) through
Prometheus `rule_files`. From `examples/prometheus`, run
`promtool test rules test.yml` to check the warning thresholds.

The 18 gauges have no visitor or sensor labels. Retained counts fall with
expiry. Highest deleted IDs describe stream boundaries, not loss counts.
Logical database bytes exclude WAL and temporary files. Queue measurements
come from the latest retained report for each sensor and include stale
reports. Check sensor freshness first. Reports age out after retention.
The largest per-sensor queue drives the pressure rule so an overloaded
sensor cannot hide behind an average. Tune the 80% threshold for the site.

These gauges measure the sensor-to-control path. Check the owner dashboard
and [CEF recovery guide](CEF_RECOVERY.md) separately for receiver delivery.
A successful scrape proves neither complete ingestion nor SIEM indexing.

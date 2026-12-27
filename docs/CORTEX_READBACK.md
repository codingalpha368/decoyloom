# Owner-side Cortex network correlation


Use a dedicated Standard API key restricted to starting XQL queries and reading
their results in the intended tenant. Scope dataset access to `xdr_data` and
the authorized endpoint population. The client calls only
`/public_api/v1/xql/start_xql_query/` and
`/public_api/v1/xql/get_query_results/`. No MCP server, collector credential,
endpoint inventory, case management or response rights are required by the code.
Verify the role in the tenant. A role allowing XQL can expose other data within
its scope, even when this tool selects only a few fields.

Preview from the trusted workstation with the alert ID and destination IPv4
address as seen by the visitor. The example uses a documentation address.

```bash
uv run python -m decoyloom.cortex_readback --alert 7 --destination 192.0.2.1 --port 8080
```

Preview reads only local control. For a live lookup, create
`~/.local/share/decoyloom/workstation/secrets/cortex_read.env` with mode 0600 using a
local secret manager. Set these variables in the file.

- `CORTEX_MCP_PAPI_URL` holds the official HTTPS tenant API origin.
- `CORTEX_MCP_PAPI_AUTH_ID` holds the API key ID.
- `CORTEX_MCP_PAPI_AUTH_HEADER` holds the Standard key.

The variable names follow the existing client convention. Never copy this
file into any container. Advanced key signing is unsupported. Append
`--execute` to submit one search. It consumes tenant query quota and sends
the source address, destination tuple and time window to Cortex. Allow for
ingestion delay. The client stops polling within 45 seconds. A timeout does
not cancel the remote job.

Results are private console output. No automatic onward forwarding or Jev
submission occurs. Compare source port, event time, endpoint and process
evidence. The search spans two minutes either side of observation and
returns at most 50 candidates. Shared IPs, missing telemetry, clock skew and
NAT affect results. A process account does not identify a human.

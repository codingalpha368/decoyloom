"""Run inside the disposable two-host test network with synthetic keys only."""

import http.client
import ssl
from pathlib import Path


def check(context, method, path, expected, token="invalid"):
    conn = http.client.HTTPSConnection("receiver.private", 9443, context=context, timeout=4)
    try:
        conn.request(method, path, body=b"{}", headers={"Authorization": "Bearer " + token})
        status = conn.getresponse().status
        if status != expected:
            raise RuntimeError(f"{method} {path}: expected {expected}, got {status}")
    finally:
        conn.close()


ctx = ssl.create_default_context(cafile="/test/link/ca.crt")
check(ctx, "POST", "/ingest", 503)
ctx.load_cert_chain("/test/link/peer.crt", "/test/link/peer.key")
check(ctx, "POST", "/ingest", 401)
ingest = Path("/test/ingest_token").read_text().strip()
check(ctx, "POST", "/ingest", 422, ingest)
check(ctx, "GET", "/ingest", 405, ingest)
for path in ("/mcp", "/v1/events", "/v1/analysis/run", "/v1/intelligence", "/ingest?extra=1"):
    check(ctx, "POST", path, 404, ingest)
print("Mutual TLS and ingestion-only route checks passed")

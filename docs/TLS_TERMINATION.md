# TLS termination for a later isolated sensor

This note describes how TLS could be terminated in front of a later isolated
external sensor. It does **not** deploy certificates, publish ports, or change
the current local Compose stack.

The decoy process continues to speak HTTP on the private ingress port. TLS, if
used later, belongs on a dedicated reverse proxy or load balancer in front of
that ingress. The sensor container must remain on the internal Docker network.

## Intended layout

```text
Visitor -> TLS terminator :443 -> ingress HTTP :8080 -> isolated sensor
Owner   -> loopback or VPN     -> control :8081
```

The terminator is the only public listener. Control, SSH and management MCP stay
off the public interface.

## Requirements

1. Use a certificate for the sensor DNS name only. Do not reuse production
   certificates or private keys from other services.
2. Terminate TLS on the isolated sensor host or a dedicated proxy VM. Do not
   terminate TLS on a production reverse proxy that can reach internal APIs.
3. Forward to one hard-coded upstream, `http://127.0.0.1:8080` or the ingress
   container address. Do not configure a dynamic upstream or an open proxy.
4. Preserve the visitor source address only through the reviewed single-hop
   contract below. The default local Compose stack leaves `TRUSTED_PROXY_CIDRS`
   empty, ignores every forwarding header, and records the TCP peer.
5. Pass through `Host`, `User-Agent`, `Accept`, `Accept-Language`, MCP headers,
   `If-Match` and `If-None-Match`. Strip inbound `X-Honeypot-*` headers.
6. Keep request body and header limits at least as strict as the ingress limits.
7. Disable unused proxy features: no directory listing, no arbitrary URL fetch,
   no websocket upgrade except the MCP HTTP transport already served by ingress.
8. Redirect HTTP to HTTPS only after the hardening checklist in
   [EXTERNAL_SENSOR.md](EXTERNAL_SENSOR.md) is complete.
9. Store private keys outside the sensor container and outside Git.
10. Keep a kill switch that removes the public 443 listener without deleting
    evidence volumes.

## Trusted-proxy source-IP contract

Ingress accepts `X-Forwarded-For` only when all of the following are true:

1. `TRUSTED_PROXY_CIDRS` is non-empty.
2. The immediate TCP peer is inside one of those CIDRs.
3. All `X-Forwarded-For` header lines are joined in arrival order. The joined
   value is at most 256 bytes and contains 1–8 hops.
4. Every hop is a valid IPv4 or IPv6 address. `[ipv6]:port` and `ipv4:port`
   forms are accepted only when the port is an integer in `0..65535`; the port
   is ignored for attribution. IPv4-mapped IPv6 addresses are normalized to
   IPv4 before CIDR matching. IPv6 zone IDs such as `fe80::1%eth0` are stripped
   before parsing so interface-scoped addresses cannot change CIDR matching or
   visitor attribution. Malformed zone IDs fail closed and keep the TCP peer.
5. Hops are read right to left. Addresses that themselves belong to
   `TRUSTED_PROXY_CIDRS` are skipped. The first remaining address is the visitor.

If any check fails, ingress keeps the TCP peer. Untrusted peers cannot spoof
`X-Forwarded-For` or `X-Honeypot-*` headers. Ingress always overwrites
`X-Honeypot-Peer` with the resolved visitor address before forwarding to the
sensor. When `TRUSTED_PROXY_CIDRS` is set, ingress rate limiting keys on that
resolved visitor address so one noisy client behind a trusted terminator cannot
throttle every visitor.

This contract is opt-in. Do not set `TRUSTED_PROXY_CIDRS` on the default local
Compose stack, and do not publish the decoy as part of enabling it.

## Example terminator sketch

This is an illustrative configuration, not a deployment artifact:

```nginx
server {
    listen 443 ssl;
    server_name sensor.example.invalid;
    ssl_certificate     /etc/agent-honeypot/tls/fullchain.pem;
    ssl_certificate_key /etc/agent-honeypot/tls/privkey.pem;
    client_max_body_size 8k;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Honeypot-Ingress "";
        proxy_set_header X-Honeypot-Peer "";
        proxy_set_header X-Honeypot-Peer-Port "";
    }
}
```

Do not copy this sketch onto a public host until source-IP handling, certificate
storage and the external-sensor checklist have been reviewed. This repository
does not install nginx, issue certificates or open firewall ports.

## PROXY protocol review

PROXY protocol is **disabled by default** and is not implemented in ingress.
Source attribution currently uses the TCP peer, or the reviewed single-hop
`X-Forwarded-For` contract when `TRUSTED_PROXY_CIDRS` is set. Do not enable
PROXY protocol on a public sensor until this review is complete.

| Variant | Encoding | Notes |
|---|---|---|
| v1 | ASCII `PROXY TCP4/TCP6 ...` line before the HTTP request | Easy to inspect, but a visitor can send a forged `PROXY` line if the listener accepts the protocol from untrusted peers. |
| v2 | Binary header with signature, family and address fields | Harder to confuse with HTTP, still fully attacker-controlled unless the immediate TCP peer is a trusted terminator. |

Trust-boundary risks:

* PROXY protocol replaces the TCP peer. If ingress trusts it from the public
  internet, a visitor can choose any source address, bypass per-visitor rate
  limits and poison session reconstruction.
* A terminator that forwards visitor-supplied PROXY headers, or that accepts
  PROXY protocol on a shared listener, collapses the trust boundary.
* Mixing PROXY protocol with `X-Forwarded-For` without a single reviewed hop
  creates two competing attribution sources.
* v1 line parsing must reject oversized, truncated or non-TCP families. v2 must
  reject unknown commands, truncated headers and LOCAL commands used to hide
  the visitor.

Fail-closed requirements if PROXY protocol is added later:

1. Accept PROXY headers only from a dedicated terminator CIDR, never from the
   public visitor network.
2. Require the terminator to strip any inbound PROXY header or forwarding
   header before writing its own.
3. If the header is missing, malformed, oversized or from an untrusted peer,
   keep the real TCP peer or drop the connection. Do not guess.
4. Continue to ignore visitor `X-Honeypot-*` headers.
5. Keep PROXY protocol off on the default local Compose stack.

Until that design is implemented and reviewed, leave PROXY protocol disabled
and keep using the existing `TRUSTED_PROXY_CIDRS` contract.

## Proposed JA3 and JA4 evidence contract

Capture is disabled. A future dedicated terminator could compute JA3 and JA4
from the actual ClientHello once per connection. Keep a bounded local record
with a random connection ID, UTC time, algorithm versions and derived values.
Omit unavailable values. Discard raw handshakes. Associate each HTTP request
on a reused connection with the same connection ID and a fresh request ID.
Strip visitor fingerprint and correlation headers before assigning IDs.

Only accept that correlation over an authenticated private hop from the
terminator to ingress. Until that exists, ignore advertised fingerprints.
Never route to control from the terminator. Apply event retention limits and
treat the result as evidence of the visible TLS stack, which may be a proxy.
Before enabling, test forged headers, direct ingress, connection reuse,
resumed sessions and failed handshakes against synthetic fixtures.

Keep unknown paths including fake credential files and unregistered
well-known endpoints on the ordinary missing-resource path. Existing synthetic
revision markers provide passive echo evidence without visitor instructions.

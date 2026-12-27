import asyncio
import contextlib
import hmac
import ipaddress
import json
import math
import re
import time
from collections import OrderedDict, deque
from urllib.parse import urlsplit

from starlette.responses import JSONResponse

from .telemetry import MAX_HEADER_BYTES, header_bytes, parse_source_port

SENSITIVE = re.compile(
    r"password|passwd|secret|authorization|cookie|api.?key|access.?token|refresh.?token|"
    r"id.?token|private.?key|credentials|code.?verifier|(?:^|[-_])token$|"
    r"^(?:key|code|signature|sig|x-amz-signature|x-amz-credential)$",
    re.IGNORECASE,
)
TOKEN_TEXT = re.compile(
    r"(?i)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*|"
    r"(?:bearer|basic)(?:\s+|%20|\+)\S+|"
    r"eyJ[\w-]{8,}\.[\w-]+(?:\.[\w-]*)?|"
    r"(?:https?|postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?)://[^/\s@]+@|"
    r"(?:sk-|gh[pousr]_|github_pat_|glpat-|xox[baprs]-|AIza|nq_ws_|hg_ws_|mf_ws_|"
    r"nq_ak_|hg_ak_|mf_ak_|nq_wh_|hg_wh_|mf_wh_|nq_sa_|hg_sa_|mf_sa_|AKIA|ASIA)"
    r"[a-zA-Z0-9_-]{12,}"
    r"""|(?![a-z_-]{1,32}=(?:%5Bredacted%5D|\[redacted\])(?:&|$))(?:password|passwd|secret|api[_-]?key|token|code[_-]?verifier|authorization[_-]?code|"""
    r"""signature|[?&](?:code|key|sig))["']?(?:\s*[:=]\s*|\s+)"""
    r"""(?:"[^"]*"|'[^']*'|(?:bearer|basic)\s+\S+|[^&\s]+)"""
)


def clean_text(value, limit):
    return str(value)[:limit].encode("utf-8", errors="replace").decode("utf-8")


def redact(value, depth=0):
    if depth > 5:
        return "[depth limit]"
    if isinstance(value, dict):
        return {
            TOKEN_TEXT.sub("[redacted]", clean_text(k, 256))[:80]: "[redacted]"
            if SENSITIVE.search(str(k))
            else redact(v, depth + 1)
            for k, v in list(value.items())[:40]
        }
    if isinstance(value, list):
        return [redact(v, depth + 1) for v in value[:40]]
    if isinstance(value, str):
        return TOKEN_TEXT.sub("[redacted]", clean_text(value, 4096))[:2048]
    if isinstance(value, float) and not math.isfinite(value):
        return "[non-finite number]"
    if value is None or isinstance(value, (int, float, bool)):
        return value
    return clean_text(value, 100)


class RejectionBudget:
    """Cap rejection logging so it cannot become a denial-of-service vector."""

    def __init__(self, per_source=5, global_limit=60, window=60):
        self.per_source = per_source
        self.global_limit = global_limit
        self.window = window
        self.sources = OrderedDict()
        self.global_events = deque()

    def allow(self, source, reason):
        now = time.monotonic()
        while self.global_events and self.global_events[0] < now - self.window:
            self.global_events.popleft()
        if len(self.global_events) >= self.global_limit:
            return False
        key = (str(source), str(reason))
        queue = self.sources.setdefault(key, deque())
        self.sources.move_to_end(key)
        while queue and queue[0] < now - self.window:
            queue.popleft()
        # Rate-limit floods are especially noisy: keep one sample per source/window.
        limit = 1 if reason == "rate_limited" else self.per_source
        if len(queue) >= limit:
            return False
        queue.append(now)
        self.global_events.append(now)
        while len(self.sources) > 2048:
            self.sources.popitem(last=False)
        return True


class Guard:
    """Bound input and reject invalid Host/Origin before any MCP or application handler."""

    def __init__(
        self,
        app,
        settings,
        control=False,
        reject_logger=None,
        internal_auth=False,
        resolve_proxy=False,
        trusted_networks=None,
    ):
        self.app, self.settings, self.control = app, settings, control
        self.reject_logger = reject_logger
        self.internal_auth = internal_auth
        self.resolve_proxy = resolve_proxy
        self.trusted_networks = trusted_networks or []
        self.clients = OrderedDict()
        self.rejections = RejectionBudget()

    async def _reject(self, scope, receive, send, status, message, reason):
        if self.reject_logger and not self.control:
            source = self._rate_key(scope)
            if self.rejections.allow(source, reason):
                with contextlib.suppress(Exception):
                    await self.reject_logger(scope, status, reason)
        payload = {"detail": message} if self.control else {"error": reason, "message": message}
        return await JSONResponse(payload, status_code=status)(scope, receive, send)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = dict(scope.get("headers", []))
        if self.control and sum(k.lower() == b"authorization" for k, _ in scope["headers"]) > 1:
            return await self._reject(scope, receive, send, 401, "Unauthorized", "unauthorized")
        if header_bytes(scope.get("headers", [])) > MAX_HEADER_BYTES:
            return await self._reject(
                scope, receive, send, 431, "The request headers are too large.", "headers_too_large"
            )
        # Only the fixed ingress receives this separate secret. External headers are replaced.
        trusted_ingress = False
        if not self.control and b"x-honeypot-ingress" in headers:
            expected = self.settings.ingress_token.encode()
            if not expected or not hmac.compare_digest(headers[b"x-honeypot-ingress"], expected):
                return await self._reject(
                    scope, receive, send, 403, "Invalid ingress", "invalid_ingress"
                )
            try:
                peer = str(ipaddress.ip_address(headers.get(b"x-honeypot-peer", b"").decode()))
            except ValueError:
                return await self._reject(scope, receive, send, 400, "Invalid peer", "invalid_peer")
            port = parse_source_port(headers.get(b"x-honeypot-peer-port", b"0").decode())
            # Mutate in place so outer middleware can still read per-request markers.
            scope["client"] = (peer, port)
            scope["hp.direct"] = headers.get(b"x-honeypot-direct") == b"1"
            trusted_ingress = True
        try:
            hostname = urlsplit("//" + headers.get(b"host", b"").decode(errors="replace")).hostname
        except ValueError:
            hostname = None
        status, message, reason = None, None, None
        internal = (not self.control) and str(scope.get("path", "")).startswith("/internal/")
        if hostname not in self.settings.hosts:
            status, message, reason = 400, "The request host is not accepted.", "invalid_host"
        elif (
            b"origin" in headers
            and headers[b"origin"].decode(errors="replace") not in self.settings.origins
        ):
            status, message, reason = 403, "The request origin is not accepted.", "invalid_origin"
        elif internal and self.internal_auth and not trusted_ingress:
            status, message, reason = 403, "Invalid ingress", "invalid_ingress"
        elif self.control and scope["path"] != "/healthz":
            expected = self.settings.read_token
            if scope["path"] == "/ingest":
                expected = self.settings.ingest_token
            elif scope["path"] == "/metrics":
                expected = self.settings.metrics_token
            elif scope["path"] == "/v1/analysis/run":
                expected = self.settings.admin_token
            actual = headers.get(b"authorization", b"")
            if not expected or not hmac.compare_digest(actual, ("Bearer " + expected).encode()):
                status, message, reason = 401, "Unauthorized", "unauthorized"
        elif not self.control and not internal:
            ip = self._rate_key(scope)
            now = time.monotonic()
            queue = self.clients.setdefault(ip, deque())
            self.clients.move_to_end(ip)
            while queue and queue[0] < now - 60:
                queue.popleft()
            if len(queue) >= self.settings.rate_per_minute:
                status, message, reason = (
                    429,
                    "The workspace is receiving too many requests.",
                    "rate_limited",
                )
            else:
                queue.append(now)
            while len(self.clients) > 2048:
                self.clients.popitem(last=False)
        if status:
            return await self._reject(scope, receive, send, status, message, reason)
        chunks, size = [], 0
        try:
            async with asyncio.timeout(5):
                while True:
                    message = await receive()
                    if message["type"] == "http.disconnect":
                        return
                    chunk = message.get("body", b"")
                    size += len(chunk)
                    if size > self.settings.max_body * (4 if self.control else 1):
                        return await self._reject(
                            scope,
                            receive,
                            send,
                            413,
                            "The request body is too large.",
                            "body_too_large",
                        )
                    chunks.append(chunk)
                    if not message.get("more_body"):
                        break
        except TimeoutError:
            return await self._reject(
                scope, receive, send, 408, "The request body timed out.", "body_timeout"
            )
        body = b"".join(chunks)
        scope["hp.body"] = body
        used = False

        async def replay():
            nonlocal used
            if not used:
                used = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        await self.app(scope, replay, send)

    def _rate_key(self, scope):
        peer = (scope.get("client") or ("unknown", 0))[0]
        if not self.resolve_proxy or not self.trusted_networks:
            return peer
        from .proxy import join_forwarded_for, resolve_visitor_ip

        forwarded = join_forwarded_for(scope.get("headers", []))
        return resolve_visitor_ip(peer, forwarded, self.trusted_networks)


def safe_json(body):
    try:
        value = json.loads(body)
        return value if isinstance(value, dict) else {}
    except (ValueError, UnicodeDecodeError, RecursionError):
        return {}

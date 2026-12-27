"""Fixed-destination HTTP ingress. No URL from a request selects its upstream."""

import asyncio
import ipaddress
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, Request
from starlette.responses import JSONResponse, Response

from .config import Settings
from .decoy import error_body
from .lan import DirectPeers, client_network
from .personas import activate_from_settings, active_persona
from .proxy import join_forwarded_for, parse_networks, resolve_visitor_ip
from .security import Guard
from .telemetry import MAX_QUERY_BYTES, capture_headers, parse_source_port, redact_query

UPSTREAM_DEADLINE = 10
BLOCKED_PROXY_PATHS = frozenset({"/healthz"})


class StripVisitorControlHeaders:
    """Drop visitor-supplied honeypot control headers before Guard sees them."""

    def __init__(self, app, cloudfront_viewer=False):
        self.app = app
        self.cloudfront_viewer = cloudfront_viewer

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            headers = [
                (key, value)
                for key, value in scope.get("headers", [])
                if not (
                    (key.decode("latin-1") if isinstance(key, bytes) else str(key))
                    .lower()
                    .startswith("x-honeypot-")
                )
            ]
            if self.cloudfront_viewer:
                # The viewer function replaces the client claim. Guard still checks the ALB peer.
                claims = [v for k, v in headers if k.lower() == b"x-nq-viewer"]
                headers = [
                    (k, v)
                    for k, v in headers
                    if k.lower() not in (b"x-forwarded-for", b"x-nq-viewer")
                ]
                if len(claims) == 1:
                    try:
                        viewer = ipaddress.IPv4Address(claims[0].decode("ascii"))
                    except ValueError:
                        pass
                    else:
                        headers.append((b"x-forwarded-for", str(viewer).encode("ascii")))
            scope = dict(scope, headers=headers)
        await self.app(scope, receive, send)


class PublicBanner:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                headers = [
                    (key, value)
                    for key, value in message.get("headers", [])
                    if key.lower() not in {b"server"}
                ]
                headers.append((b"server", active_persona().server_banner.encode("ascii")))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_wrapper)


def create_ingress(settings=None, transport=None):
    settings = settings or Settings.from_env()
    settings.require("ingress_token")
    activate_from_settings(settings)
    trusted_networks = parse_networks(settings.trusted_proxy_cidrs)

    @asynccontextmanager
    async def lifespan(app):
        async with httpx.AsyncClient(
            base_url="http://sensor:8080",
            timeout=httpx.Timeout(8, pool=1),
            limits=httpx.Limits(max_connections=32, max_keepalive_connections=8),
            trust_env=False,
            follow_redirects=False,
            transport=transport,
        ) as client:
            app.state.client = client
            yield

    app = FastAPI(docs_url=None, openapi_url=None, lifespan=lifespan)

    async def report_rejection(scope, status, reason):
        client = getattr(app.state, "client", None)
        if client is None:
            return
        header_items = [
            (
                k.decode("latin-1") if isinstance(k, bytes) else str(k),
                v.decode("latin-1") if isinstance(v, bytes) else str(v),
            )
            for k, v in scope.get("headers", [])
        ]
        raw_headers = {}
        for name, value in header_items:
            raw_headers.setdefault(name, value)
        peer = resolve_visitor_ip(
            (scope.get("client") or ("unknown", 0))[0],
            join_forwarded_for(header_items),
            trusted_networks,
        )
        port = parse_source_port((scope.get("client") or ("unknown", 0))[1])
        headers = {
            "X-Honeypot-Ingress": settings.ingress_token,
            "X-Honeypot-Peer": peer,
            "X-Honeypot-Peer-Port": str(port),
            "content-type": "application/json",
        }
        payload = {
            "status": status,
            "reason": reason,
            "path": str(scope.get("path", ""))[:256],
            "http_method": str(scope.get("method", ""))[:16],
            "query": redact_query(scope.get("query_string", b"")),
            "headers": capture_headers(raw_headers),
        }
        try:
            await client.post("/internal/rejections", headers=headers, json=payload)
        except httpx.HTTPError:
            return

    @app.get("/healthz", include_in_schema=False)
    async def health():
        return {"status": "ok"}

    @app.exception_handler(404)
    async def ingress_not_found(_request, _exc):
        return JSONResponse(
            error_body("not_found", "The requested workspace resource was not found."),
            status_code=404,
        )

    @app.exception_handler(405)
    async def ingress_method_not_allowed(_request, _exc):
        return JSONResponse(
            error_body(
                "method_not_allowed",
                "The requested method is not allowed for this resource.",
            ),
            status_code=405,
        )

    @app.api_route(
        "/{path:path}", methods=["GET", "POST", "DELETE", "PUT", "PATCH", "OPTIONS", "HEAD"]
    )
    async def forward(path: str, request: Request):
        request_path = "/" + path if path else "/"
        if request_path in BLOCKED_PROXY_PATHS or request_path.startswith("/internal/"):
            return JSONResponse(
                error_body("not_found", "The requested workspace resource was not found."),
                status_code=404,
            )
        headers = {}
        captured = capture_headers(request.headers)
        # Preserve the visitor's header order for later client classification.
        for name, _value in request.headers.items():
            lower = name.lower()
            if lower in captured and lower not in headers:
                headers[lower] = captured[lower]
            elif lower.startswith("mcp-") and lower not in headers:
                headers[lower] = _value[:256]
        from .canaries import extract_header_tokens, presented_digests

        digest_header = presented_digests(extract_header_tokens(request.headers))
        if digest_header:
            headers["X-Honeypot-Presented-Canaries"] = digest_header
        visitor = resolve_visitor_ip(
            request.client.host,
            join_forwarded_for(request.headers),
            trusted_networks,
        )
        headers["X-Honeypot-Ingress"] = settings.ingress_token
        headers["X-Honeypot-Peer"] = visitor
        if not trusted_networks and not settings.cloudfront_viewer:
            headers["X-Honeypot-Direct"] = "1"
        headers["X-Honeypot-Peer-Port"] = str(parse_source_port(request.client.port))
        query = request.scope.get("query_string", b"")[:MAX_QUERY_BYTES]
        raw_path = request.scope.get("raw_path", b"/").split(b"?", 1)[0]
        if query:
            raw_path = raw_path + b"?" + query
        # The host is literal; leading // or absolute-form client paths cannot change it.
        url = httpx.URL("http://sensor:8080").copy_with(raw_path=raw_path)
        try:
            async with (
                asyncio.timeout(UPSTREAM_DEADLINE),
                app.state.client.stream(
                    request.method, url, headers=headers, content=request.scope.get("hp.body", b"")
                ) as response,
            ):
                chunks, size = [], 0
                async for chunk in response.aiter_bytes():
                    size += len(chunk)
                    if size > 1_048_576:
                        return Response(status_code=502)
                    chunks.append(chunk)
                outgoing = {
                    k: v
                    for k, v in response.headers.items()
                    if k.lower()
                    in (
                        "content-type",
                        "allow",
                        "etag",
                        "content-disposition",
                        "x-content-type-options",
                        "cache-control",
                    )
                    or k.lower().startswith("mcp-")
                }
                return Response(
                    b"".join(chunks), status_code=response.status_code, headers=outgoing
                )
        except TimeoutError:
            return Response(status_code=504)
        except httpx.HTTPError:
            return Response(status_code=502)

    app.add_middleware(
        Guard,
        settings=settings,
        reject_logger=report_rejection,
        resolve_proxy=True,
        trusted_networks=trusted_networks,
    )
    app.add_middleware(PublicBanner)
    app.add_middleware(StripVisitorControlHeaders, cloudfront_viewer=settings.cloudfront_viewer)
    network = client_network(settings)
    if network is not None:
        app.add_middleware(DirectPeers, network=network)
    return app

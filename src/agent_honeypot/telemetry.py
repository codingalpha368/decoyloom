"""Bounded capture and redaction of client fingerprint signals."""

import hashlib
import re
from urllib.parse import parse_qsl, urlencode

from .personas import marker_pattern


def _clean_text(value, limit):
    return str(value)[:limit].encode("utf-8", errors="replace").decode("utf-8")


SENSITIVE = None
TOKEN_TEXT = None


def _patterns():
    global SENSITIVE, TOKEN_TEXT
    if SENSITIVE is None:
        from .security import SENSITIVE as sensitive
        from .security import TOKEN_TEXT as token_text

        SENSITIVE = sensitive
        TOKEN_TEXT = token_text
    return SENSITIVE, TOKEN_TEXT

# Useful client headers for fingerprinting and session reconstruction.
# Secrets, cookies and hop-by-hop headers are never retained.
CAPTURE_HEADERS = frozenset(
    {
        "accept",
        "accept-encoding",
        "accept-language",
        "cache-control",
        "connection",
        "content-type",
        "if-match",
        "if-none-match",
        "last-event-id",
        "mcp-protocol-version",
        "mcp-session-id",
        "origin",
        "pragma",
        "referer",
        "sec-ch-ua",
        "sec-fetch-dest",
        "sec-fetch-mode",
        "sec-fetch-site",
        "user-agent",
        "x-request-id",
    }
)
DROP_HEADERS = frozenset(
    {
        "authorization",
        "cookie",
        "proxy-authorization",
        "set-cookie",
        "x-api-key",
        "x-honeypot-ingress",
        "x-honeypot-peer",
        "x-honeypot-peer-port",
    }
)
MAX_HEADER_BYTES = 16_384
MAX_CAPTURED_HEADERS = 32
MAX_HEADER_NAME = 64
MAX_HEADER_VALUE = 256
MAX_QUERY_BYTES = 1_024
MAX_HEADER_ORDER = 32
SESSION_IDLE_SECONDS = 1_800
MARKER_PATTERN = marker_pattern()


def header_bytes(headers):
    total = 0
    items = headers.items() if hasattr(headers, "items") else headers
    for key, value in items:
        name = key if isinstance(key, str) else key.decode("latin-1", errors="replace")
        raw = value if isinstance(value, str) else value.decode("latin-1", errors="replace")
        total += len(name) + len(raw) + 4
    return total


def _as_text(value):
    if isinstance(value, bytes):
        return value.decode("latin-1", errors="replace")
    return str(value)


def _header_items(headers):
    if hasattr(headers, "items"):
        return list(headers.items())
    return list(headers)


def header_order(headers):
    """Return non-secret header names in arrival order for client fingerprinting."""
    names = []
    seen = set()
    for key, _value in _header_items(headers):
        name = _as_text(key).lower()[:MAX_HEADER_NAME]
        if not name or name in DROP_HEADERS or name in seen:
            continue
        sensitive, token_text = _patterns()
        if sensitive.search(name) or token_text.search(name):
            continue
        seen.add(name)
        names.append(name)
        if len(names) >= MAX_HEADER_ORDER:
            break
    return names


def capture_headers(headers):
    captured = {}
    items = _header_items(headers)
    for key, value in items:
        sensitive, token_text = _patterns()
        name = _as_text(key).lower()[:MAX_HEADER_NAME]
        if name in DROP_HEADERS or sensitive.search(name) or token_text.search(name):
            continue
        if name not in CAPTURE_HEADERS and not name.startswith("mcp-"):
            continue
        if name in captured:
            continue
        text = token_text.sub("[redacted]", _clean_text(_as_text(value), MAX_HEADER_VALUE))
        captured[name] = text
        if len(captured) >= MAX_CAPTURED_HEADERS:
            break
    return captured


def redact_query(query):
    raw = query if isinstance(query, (bytes, bytearray)) else str(query).encode("utf-8", "replace")
    raw = raw[:MAX_QUERY_BYTES]
    text = raw.decode("utf-8", errors="replace")
    if not text:
        return ""
    sensitive, token_text = _patterns()
    pairs = []
    for key, value in parse_qsl(text, keep_blank_values=True)[:40]:
        name = token_text.sub("[redacted]", _clean_text(key, MAX_QUERY_BYTES))[:80]
        if sensitive.search(key):
            pairs.append((name, "[redacted]"))
        else:
            pairs.append((name, token_text.sub("[redacted]", _clean_text(value, MAX_QUERY_BYTES))[:256]))
    return urlencode(pairs)[:MAX_QUERY_BYTES]


def client_fingerprint(headers, extra=""):
    captured = headers if isinstance(headers, dict) else capture_headers(headers)
    material = "|".join(
        [
            captured.get("user-agent", ""),
            captured.get("accept-language", ""),
            captured.get("mcp-protocol-version", ""),
            captured.get("mcp-session-id", ""),
            extra or "",
        ]
    )
    return hashlib.sha256(material.encode("utf-8", errors="replace")).hexdigest()[:16]


def parse_source_port(value):
    try:
        port = int(value)
    except (TypeError, ValueError):
        return 0
    return port if 0 <= port <= 65535 else 0


MCP_CLIENT = re.compile(r"^[A-Za-z0-9._: /-]{1,80}$")


def _mcp_meta(params):
    if not isinstance(params, dict):
        return {}
    meta = params.get("_meta")
    return meta if isinstance(meta, dict) else {}


def _mcp_client_info(params):
    if not isinstance(params, dict):
        return {}
    info = params.get("clientInfo") or params.get("client_info") or {}
    if isinstance(info, dict) and info:
        return info
    meta = _mcp_meta(params)
    info = (
        meta.get("io.modelcontextprotocol/clientInfo")
        or meta.get("clientInfo")
        or meta.get("client_info")
        or {}
    )
    return info if isinstance(info, dict) else {}


def mcp_client_name(params):
    info = _mcp_client_info(params)
    name = _clean_text(info.get("name", ""), 80)
    return name if MCP_CLIENT.match(name) else ""


def mcp_initialize(params):
    """Capture self-asserted MCP initialize fields. Names are not identity proof."""
    if not isinstance(params, dict):
        return {}
    info = _mcp_client_info(params)
    meta = _mcp_meta(params)
    capabilities = params.get("capabilities") if isinstance(params.get("capabilities"), dict) else {}
    if not capabilities:
        meta_caps = meta.get("io.modelcontextprotocol/clientCapabilities")
        capabilities = meta_caps if isinstance(meta_caps, dict) else {}
    version = _clean_text(info.get("version", ""), 40)
    protocol = _clean_text(
        params.get("protocolVersion")
        or params.get("protocol_version")
        or meta.get("io.modelcontextprotocol/protocolVersion")
        or "",
        32,
    )
    return {
        "protocol_version": protocol,
        "client_name": mcp_client_name(params),
        "client_version": version if MCP_CLIENT.match(version) else "",
        "capability_keys": sorted(str(key)[:40] for key in list(capabilities)[:12]),
    }


def extract_markers(value):
    return {match.group(0).upper() for match in MARKER_PATTERN.finditer(str(value or ""))}

"""Synthetic canary credential types, prefixes and request scanning.

Raw credential values are issued only on the public decoy surface. Stored
telemetry keeps a 16-character fingerprint plus type and scope metadata.
"""

from __future__ import annotations

import hashlib
import re

CANARY_TYPES = (
    "service_token",
    "api_key",
    "webhook_secret",
    "service_account_token",
)

TYPE_PREFIX_ATTR = {
    "service_token": "token_prefix",
    "api_key": "api_key_prefix",
    "webhook_secret": "webhook_prefix",
    "service_account_token": "service_account_prefix",
}

DEFAULT_SCOPES = {
    "service_token": "project-export",
    "api_key": "integration-read",
    "webhook_secret": "webhook-verify",
    "service_account_token": "service-account",
}

PREFIX_PATTERN = re.compile(r"^[a-z]{2}_(?:ws|ak|wh|sa)_$")
TOKEN_BODY = r"[A-Za-z0-9_-]{16,}"
PRESENTED_DIGESTS = re.compile(r"^[a-f0-9]{64}(?:,[a-f0-9]{64}){0,7}$")
CORRELATION_HEADERS = (
    "authorization",
    "x-api-key",
    "x-webhook-signature",
)


def persona_prefixes(persona) -> tuple[str, ...]:
    return tuple(getattr(persona, attr) for attr in TYPE_PREFIX_ATTR.values())


def all_prefixes() -> tuple[str, ...]:
    from .personas import PERSONAS

    prefixes = []
    for persona in PERSONAS.values():
        prefixes.extend(persona_prefixes(persona))
    return tuple(prefixes)


def token_pattern() -> re.Pattern[str]:
    prefixes = "|".join(re.escape(prefix) for prefix in all_prefixes())
    return re.compile(rf"(?:{prefixes}){TOKEN_BODY}")


def classify_canary(value: str) -> str | None:
    text = str(value or "")
    from .personas import PERSONAS

    for persona in PERSONAS.values():
        for canary_type, attr in TYPE_PREFIX_ATTR.items():
            prefix = getattr(persona, attr)
            if text.startswith(prefix) and len(text) > len(prefix) + 8:
                return canary_type
    return None


def is_canary_token(value: str) -> bool:
    return classify_canary(value) is not None


def canary_digest(value: str) -> str:
    return hashlib.sha256(str(value).encode("utf-8", errors="replace")).hexdigest()


def canary_id(value: str) -> str:
    return canary_digest(value)[:16]


def extract_canary_tokens(blob) -> list[str]:
    text = str(blob or "")
    if not text:
        return []
    found = []
    seen = set()
    for match in token_pattern().finditer(text):
        token = match.group(0)
        if token not in seen:
            seen.add(token)
            found.append(token)
        if len(found) >= 8:
            break
    return found


def extract_header_tokens(headers) -> list[str]:
    items = headers.items() if hasattr(headers, "items") else headers
    chunks = []
    for key, value in items:
        name = key.decode("latin-1") if isinstance(key, bytes) else str(key)
        if name.lower() not in CORRELATION_HEADERS:
            continue
        text = value.decode("latin-1") if isinstance(value, bytes) else str(value)
        chunks.append(text[:512])
    return extract_canary_tokens(" ".join(chunks))


def presented_digests(tokens) -> str:
    digests = []
    seen = set()
    for token in tokens:
        digest = canary_digest(token)
        if digest not in seen:
            seen.add(digest)
            digests.append(digest)
        if len(digests) >= 8:
            break
    return ",".join(digests)


def parse_presented_digests(value: str) -> list[str]:
    text = str(value or "").strip().lower()
    if not text or not PRESENTED_DIGESTS.fullmatch(text):
        return []
    return text.split(",")


def surface_for(path="", tool_name="", kind="") -> str:
    if kind == "model.request" or str(path) in {"/v1/chat/completions", "/api/chat"}:
        return "model"
    if str(path).rstrip("/") == "/mcp" or tool_name:
        return "mcp"
    return "rest"


def action_for(path="", tool_name="", http_method="") -> str:
    if tool_name:
        return str(tool_name)[:80]
    text = str(path or "")[:256]
    if http_method:
        return f"{http_method} {text}"[:96]
    return text


def scope_hash(scope: str) -> str:
    return hashlib.sha256(str(scope or "").encode("utf-8", errors="replace")).hexdigest()[:16]

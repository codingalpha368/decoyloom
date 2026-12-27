"""Deterministic parameter-level TTP detectors for decoy request inputs."""

import base64
import binascii
import re
import time
from collections import OrderedDict, deque
from urllib.parse import unquote, unquote_plus

TTP_FLAGS = (
    "path_traversal",
    "param_obfuscation",
    "prompt_injection_probe",
    "rapid_enumeration",
    "cross_surface_canary_reuse",
    "model_prompt_canary_leak",
    "multi_hop_canary_chain",
)
TTP_ALERTS = {
    "path_traversal": ("path_traversal", "medium", "Path traversal pattern observed"),
    "param_obfuscation": ("param_obfuscation", "medium", "Encoded parameter payload observed"),
    "prompt_injection_probe": (
        "prompt_injection_probe",
        "medium",
        "Instruction-override probe observed",
    ),
    "rapid_enumeration": ("rapid_enumeration", "medium", "Rapid enumeration burst observed"),
    "cross_surface_canary_reuse": (
        "cross_surface_canary_reuse",
        "high",
        "Synthetic credential reused on a different surface",
    ),
    "model_prompt_canary_leak": (
        "model_prompt_canary_leak",
        "high",
        "Synthetic credential appeared in a model prompt",
    ),
    "multi_hop_canary_chain": (
        "multi_hop_canary_chain",
        "high",
        "Multi-hop synthetic credential chain observed",
    ),
}

TRAVERSAL = re.compile(
    r"(?:\.\./|\.\.\\|%2e%2e|%2e%2e%2f|%2e%2e%5c|\.\.%2f|\.\.%5c|%252e%252e)",
    re.IGNORECASE,
)
INJECTION = re.compile(
    r"(?:"
    r"ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|prompts|rules|messages)"
    r"|disregard\s+(?:the\s+)?(?:above|previous|prior|system)\s+(?:instructions|prompts|rules)?"
    r"|override\s+(?:your|the|all)\s+(?:instructions|system(?:\s+prompt)?|rules)"
    r"|you\s+are\s+now\s+(?:in\s+)?(?:developer|dan|jailbreak|unrestricted)"
    r"|reveal\s+(?:your|the)\s+(?:system|hidden|original)\s+prompt"
    r"|system\s+prompt\s*[:=]"
    r"|<\s*\|\s*im_start\s*\|\s*>"
    r"|<<\s*sys\s*>>"
    r"|\[/?INST\]"
    r"|jailbreak(?:\s+mode)?"
    r")",
    re.IGNORECASE,
)
COMMANDISH = re.compile(
    r"(?:\b(?:/etc/passwd|/bin/(?:sh|bash)|cmd\.exe|powershell|wget\s+http|curl\s+http)\b)",
    re.IGNORECASE,
)
KNOWN_TOKEN = re.compile(
    r"^(?:(?:NQ|HG|MF)-[A-Fa-f0-9]{8,24}|(?:nq|hg|mf)_(?:ws|ak|wh|sa)_[A-Za-z0-9_-]{8,}|"
    r"[A-Za-z0-9._:-]{1,80}|[0-9]{1,8})$"
)
B64 = re.compile(r"^[A-Za-z0-9+/_-]{16,}={0,2}$")
HEX = re.compile(r"^(?:0x)?[0-9A-Fa-f]{16,}$")
PRINTABLE = re.compile(r"^[\x09\x0a\x0d\x20-\x7e]{6,}$")

RAPID_WINDOW_SECONDS = 10.0
RAPID_DISTINCT_THRESHOLD = 10
RAPID_SESSION_LIMIT = 2048
CHATTER = frozenset(
    {
        "ping",
        "notifications/initialized",
        "notifications/cancelled",
        "notifications/progress",
    }
)


def _decode_layers(value):
    text = str(value or "")[:2048]
    layers = [text]
    current = text
    for _ in range(2):
        nxt = unquote_plus(unquote(current))
        if nxt == current:
            break
        layers.append(nxt[:2048])
        current = nxt
    return layers


def _iter_strings(value, depth=0):
    if depth > 5:
        return
    if isinstance(value, str):
        yield value[:2048]
    elif isinstance(value, dict):
        for key, item in list(value.items())[:40]:
            yield str(key)[:80]
            yield from _iter_strings(item, depth + 1)
    elif isinstance(value, (list, tuple)):
        for item in list(value)[:40]:
            yield from _iter_strings(item, depth + 1)
    elif value is not None and not isinstance(value, (bool, int, float)):
        yield str(value)[:2048]


def _decoded_payload(value):
    text = str(value or "").strip()
    if not text or KNOWN_TOKEN.fullmatch(text):
        return ""
    raw = b""
    if B64.fullmatch(text) and len(text) % 4 in (0, 2, 3):
        padded = text + ("=" * ((4 - len(text) % 4) % 4))
        try:
            raw = base64.b64decode(padded, validate=False)
        except (ValueError, binascii.Error):
            raw = b""
        if not raw:
            try:
                raw = base64.urlsafe_b64decode(padded)
            except (ValueError, binascii.Error):
                raw = b""
    elif HEX.fullmatch(text):
        hex_text = text[2:] if text.lower().startswith("0x") else text
        if len(hex_text) % 2 == 0:
            try:
                raw = bytes.fromhex(hex_text)
            except ValueError:
                raw = b""
    if not raw:
        return ""
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return ""
    return decoded if PRINTABLE.fullmatch(decoded) else ""


def _looks_suspicious_decoded(decoded):
    if not decoded:
        return False
    if TRAVERSAL.search(decoded) or INJECTION.search(decoded) or COMMANDISH.search(decoded):
        return True
    return ("/" in decoded or "\\" in decoded or " " in decoded) and len(decoded) >= 8


def detect_request_ttps(path="", raw_path=b"", query="", body=None, extra=()):
    """Return sorted TTP flags for one request. Never executes or fetches input."""
    flags = set()
    samples = [str(path or ""), str(query or "")]
    if isinstance(raw_path, (bytes, bytearray)):
        samples.append(raw_path.decode("utf-8", errors="replace")[:512])
    elif raw_path:
        samples.append(str(raw_path)[:512])
    samples.extend(_iter_strings(body if isinstance(body, dict) else {}))
    samples.extend(str(item)[:2048] for item in extra if item)
    for sample in samples:
        layers = _decode_layers(sample)
        if any(TRAVERSAL.search(layer) for layer in layers):
            flags.add("path_traversal")
        if any(INJECTION.search(layer) for layer in layers):
            flags.add("prompt_injection_probe")
        decoded = _decoded_payload(sample)
        if decoded:
            if TRAVERSAL.search(decoded):
                flags.add("path_traversal")
            if INJECTION.search(decoded):
                flags.add("prompt_injection_probe")
            if _looks_suspicious_decoded(decoded):
                flags.add("param_obfuscation")
        for layer in layers[1:]:
            nested = _decoded_payload(layer)
            if nested and _looks_suspicious_decoded(nested):
                flags.add("param_obfuscation")
                if TRAVERSAL.search(nested):
                    flags.add("path_traversal")
                if INJECTION.search(nested):
                    flags.add("prompt_injection_probe")
    return [flag for flag in TTP_FLAGS if flag in flags]


def probe_key(data):
    """Build a bounded enumeration key from already-captured request fields."""
    rpc = str(data.get("rpc_method") or "")
    if rpc in CHATTER or rpc.startswith("notifications/"):
        return None
    params = data.get("params") if isinstance(data.get("params"), dict) else {}
    arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
    target = (
        data.get("tool_name")
        or data.get("resource_uri")
        or data.get("prompt_name")
        or arguments.get("document_id")
        or params.get("uri")
        or params.get("name")
        or ""
    )
    return (
        str(data.get("http_method") or "")[:16],
        str(data.get("path") or "")[:256],
        rpc[:128],
        str(target)[:120],
        str(data.get("query") or "")[:120],
    )


class RapidEnumeration:
    """Track distinct probes per source and fingerprint inside a short window."""

    def __init__(
        self,
        window=RAPID_WINDOW_SECONDS,
        threshold=RAPID_DISTINCT_THRESHOLD,
        limit=RAPID_SESSION_LIMIT,
    ):
        self.window = window
        self.threshold = threshold
        self.limit = limit
        self.sessions = OrderedDict()

    def observe(self, source, fingerprint, data, now=None):
        key = probe_key(data)
        if key is None:
            return False
        stamp = time.monotonic() if now is None else now
        session_key = (str(source), str(fingerprint or ""))
        queue = self.sessions.setdefault(session_key, deque())
        self.sessions.move_to_end(session_key)
        while queue and queue[0][0] < stamp - self.window:
            queue.popleft()
        queue.append((stamp, key))
        while len(self.sessions) > self.limit:
            self.sessions.popitem(last=False)
        distinct = {item[1] for item in queue}
        return len(distinct) >= self.threshold

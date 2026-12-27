"""Pseudonymize visitor addresses before telemetry leaves the collector."""

import hashlib
import hmac
import ipaddress
import re

IP_KEYS = frozenset(
    {
        "source_ip",
        "issued_source",
        "peer",
        "client_ip",
        "remote_addr",
    }
)
BRACKET_IPV6 = re.compile(
    r"\[(?P<ip>[0-9A-Fa-f:.]+)(?:%(?P<zone>[A-Za-z0-9._-]+))?\](?::(?P<port>\d+))?"
)
BARE_IPV6 = re.compile(
    r"(?<![0-9A-Fa-f:.])(?P<ip>(?:[0-9A-Fa-f]{0,4}:){2,7}"
    r"(?:[0-9A-Fa-f]{0,4}|(?:\d{1,3}\.){3}\d{1,3}))"
    r"(?:%(?P<zone>[A-Za-z0-9._-]+))?(?::(?P<port>\d+))?(?![0-9A-Fa-f:.])"
)
IPV4_PORT = re.compile(
    r"(?<![\d.])(?P<ip>(?:\d{1,3}\.){3}\d{1,3})(?::(?P<port>\d+))?(?![\d.])"
)


def _normalize_ip_text(value):
    text = str(value or "").strip()
    if "%" in text:
        text = text.split("%", 1)[0]
    address = ipaddress.ip_address(text)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return str(address.ipv4_mapped)
    return str(address)


def pseudonymize_ip(value, salt):
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        normalized = _normalize_ip_text(text)
    except ValueError:
        normalized = text
    digest = hmac.new(
        str(salt).encode("utf-8", errors="replace"),
        normalized.encode("utf-8", errors="replace"),
        hashlib.sha256,
    ).hexdigest()
    return "anon_" + digest[:16]


def _looks_like_ip(value):
    try:
        _normalize_ip_text(value)
        return True
    except ValueError:
        return False


def _replace_endpoint(ip, port, salt):
    if not _looks_like_ip(ip):
        return None
    token = pseudonymize_ip(ip, salt)
    if port:
        return f"{token}:{port}"
    return token


def _scrub_text(value, salt):
    text = str(value)

    def replace_bracket(match):
        replaced = _replace_endpoint(match.group("ip"), match.group("port"), salt)
        return replaced if replaced is not None else match.group(0)

    def replace_ipv6(match):
        replaced = _replace_endpoint(match.group("ip"), match.group("port"), salt)
        return replaced if replaced is not None else match.group(0)

    def replace_ipv4(match):
        replaced = _replace_endpoint(match.group("ip"), match.group("port"), salt)
        return replaced if replaced is not None else match.group(0)

    text = BRACKET_IPV6.sub(replace_bracket, text)
    text = BARE_IPV6.sub(replace_ipv6, text)
    return IPV4_PORT.sub(replace_ipv4, text)


def scrub_for_external(value, salt, key=""):
    """Replace visitor IPs in nested evidence. The mapping salt never leaves the host."""
    if isinstance(value, dict):
        cleaned = {}
        for raw_key, item in value.items():
            name = _scrub_text(str(raw_key), salt)
            if name in IP_KEYS or name.endswith("_ip"):
                cleaned[name] = (
                    pseudonymize_ip(item, salt) if item not in (None, "") else item
                )
            else:
                cleaned[name] = scrub_for_external(item, salt, name)
        return cleaned
    if isinstance(value, list):
        return [scrub_for_external(item, salt, key) for item in value]
    if isinstance(value, str):
        if key in IP_KEYS or _looks_like_ip(value):
            return pseudonymize_ip(value, salt)
        return _scrub_text(value, salt)
    return value

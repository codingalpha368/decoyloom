"""Fail-closed source-IP selection for an optional trusted TLS terminator."""

import ipaddress

MAX_FORWARDED_FOR = 256
MAX_FORWARDED_HOPS = 8


def parse_networks(values):
    networks = []
    for value in values or []:
        if hasattr(value, "network_address"):
            networks.append(value)
        else:
            networks.append(ipaddress.ip_network(str(value), strict=False))
    return networks


def _strip_zone_id(value):
    """Drop an IPv6 zone ID so CIDR matching uses the unscoped address."""
    text = str(value or "").strip()
    if "%" not in text:
        return text
    host, zone = text.split("%", 1)
    if not host or not zone or "%" in zone or "/" in zone:
        raise ValueError("Invalid IPv6 zone ID")
    return host


def normalize_ip(value):
    address = ipaddress.ip_address(_strip_zone_id(value))
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return str(address.ipv4_mapped)
    return str(address)


def _valid_port(value):
    if not str(value).isdigit():
        return False
    port = int(value)
    return 0 <= port <= 65535


def _peer_trusted(peer, networks):
    try:
        address = ipaddress.ip_address(normalize_ip(peer))
    except ValueError:
        return False
    return any(address in network for network in networks)


def _parse_hop(value):
    text = str(value or "").strip()
    if not text:
        return None
    if text.startswith("["):
        end = text.find("]")
        if end < 0:
            return None
        host = text[1:end]
        rest = text[end + 1 :]
        if rest and (not rest.startswith(":") or not _valid_port(rest[1:])):
            return None
        try:
            return normalize_ip(_strip_zone_id(host))
        except ValueError:
            return None
    if text.count(":") == 1 and "." in text:
        host, port = text.rsplit(":", 1)
        if not _valid_port(port):
            return None
        text = host
    try:
        return normalize_ip(_strip_zone_id(text))
    except ValueError:
        return None


def join_forwarded_for(headers):
    """Join every X-Forwarded-For header line in arrival order."""
    values = []
    if hasattr(headers, "getlist"):
        return ", ".join(value for value in headers.getlist("x-forwarded-for") if value)
    items = headers.items() if hasattr(headers, "items") else headers
    for key, value in items:
        name = key.decode("latin-1") if isinstance(key, bytes) else str(key)
        if name.lower() != "x-forwarded-for":
            continue
        text = value.decode("latin-1") if isinstance(value, bytes) else str(value)
        values.append(text)
    return ", ".join(values)


def resolve_visitor_ip(peer_ip, forwarded_for, trusted_cidrs):
    """Return the TCP peer unless a trusted proxy supplies a valid client hop.

    The contract is single-hop and fail-closed:
    * empty TRUSTED_PROXY_CIDRS ignores every forwarding header
    * an untrusted TCP peer cannot spoof X-Forwarded-For
    * invalid, empty or oversized values keep the TCP peer
    * hops are read right to left; trusted proxy hops are skipped
    """
    try:
        peer = normalize_ip(peer_ip) if peer_ip else ""
    except ValueError:
        peer = str(peer_ip or "")
    networks = parse_networks(trusted_cidrs)
    if not networks or not _peer_trusted(peer, networks):
        return peer or str(peer_ip or "")
    raw = str(forwarded_for or "")
    if not raw or len(raw) > MAX_FORWARDED_FOR:
        return peer
    hops = [part.strip() for part in raw.split(",")]
    if not hops or len(hops) > MAX_FORWARDED_HOPS or any(not hop for hop in hops):
        return peer
    parsed = []
    for hop in hops:
        address = _parse_hop(hop)
        if address is None:
            return peer
        parsed.append(address)
    for address in reversed(parsed):
        if not _peer_trusted(address, networks):
            return address
    return peer

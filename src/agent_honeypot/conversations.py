"""Bounded hints for direct, sessionless MCP conversations on a single sensor."""

import secrets
import time
from collections import OrderedDict

from .telemetry import SESSION_IDLE_SECONDS


class Conversations:
    """A fresh discovery can distinguish connections, never operators.

    The sensor's ASGI worker calls resolve synchronously before dispatch. Eviction or
    restart loses the hints. No mapping grants access or controls credentials.
    """

    def __init__(self, capacity=1024, per_client=8):
        self.capacity = capacity
        self.per_client = per_client
        self.groups = OrderedDict()

    def resolve(self, ip, base, port, method):
        if not port:
            return base, "no_direct_port"
        now = time.monotonic()
        key = (ip, base)
        group = self.groups.get(key)
        if group is not None:
            for old_port, (_, seen) in list(group.items()):
                if now - seen >= SESSION_IDLE_SECONDS:
                    del group[old_port]
            if not group:
                del self.groups[key]
                group = None
        if group is None:
            if method != "server/discover":
                return base, "fingerprint_only"
            group = self.groups[key] = OrderedDict()
            if len(self.groups) > self.capacity:
                self.groups.popitem(last=False)
        self.groups.move_to_end(key)
        if port in group:
            tag = group[port][0]
            basis = "discovery_connection"
        elif method == "server/discover":
            tag = secrets.token_hex(8)
            basis = "distinct_discovery" if group else "first_discovery"
            if len(group) >= self.per_client:
                group.popitem(last=False)
        elif len(group) == 1:
            # One possible continuation. Preserve a port-changing client's sequence.
            existing = next(iter(group))
            tag = group[existing][0]
            group[existing] = (tag, now)
            return tag, "possible_continuation"
        else:
            # Never guess which of multiple known streams owns an unbound request.
            return base, "ambiguous_connection"
        group[port] = (tag, now)
        group.move_to_end(port)
        return tag, basis

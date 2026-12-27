"""Optional direct-peer boundary for a dedicated private decoy listener."""

from ipaddress import IPv4Address, IPv4Network

from starlette.responses import Response

PRIVATE = tuple(IPv4Network(value) for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def client_network(settings):
    if settings.lan_clients is None:
        return None
    if (
        settings.deployment_profile != "lan"
        or settings.trusted_proxy_cidrs
        or settings.cloudfront_viewer
    ):
        raise ValueError("LAN_CLIENTS requires a direct LAN ingress with no proxy")
    network = IPv4Network(settings.lan_clients, strict=True)
    if not any(network.subnet_of(block) for block in PRIVATE):
        raise ValueError("LAN_CLIENTS requires a private IPv4 subnet")
    return network


class DirectPeers:
    """Check the socket before header handling, rate limits and rejection logging."""

    def __init__(self, app, network):
        self.app = app
        self.network = network

    async def __call__(self, scope, receive, send):
        if scope["type"] == "websocket":
            return await send({"type": "websocket.close", "code": 1008})
        if scope["type"] == "http":
            try:
                peer = IPv4Address((scope.get("client") or ("", 0))[0])
            except ValueError:
                peer = None
            local_health = peer == IPv4Address("127.0.0.1") and scope["path"] == "/healthz"
            if not local_health and (peer is None or peer not in self.network):
                return await Response(status_code=403)(scope, receive, send)
        await self.app(scope, receive, send)

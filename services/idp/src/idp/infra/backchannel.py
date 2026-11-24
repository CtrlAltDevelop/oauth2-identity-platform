"""Delivery of OIDC Back-Channel Logout tokens (spec §10.7). Best effort, never blocks logout."""

import asyncio
import ipaddress
import socket
from ipaddress import IPv4Network, IPv6Network, ip_network
from urllib.parse import urlsplit

import httpx
import structlog

IPNetwork = IPv4Network | IPv6Network
log = structlog.get_logger()
POST_TIMEOUT = 3.0
MAX_CONCURRENT = 10


class BackchannelNotifier:
    def __init__(self, allowed_networks: tuple[IPNetwork, ...] = ()) -> None:
        self._allowed = allowed_networks
        self._tasks: set[asyncio.Task[None]] = set()  # keep references so tasks are not collected
        self._limit = asyncio.Semaphore(MAX_CONCURRENT)

    def dispatch(self, deliveries: list[tuple[str, str, str]]) -> None:
        """Each delivery is (client_id, uri, logout_token). Fire and forget."""
        for client_id, uri, token in deliveries:
            task = asyncio.create_task(self._post(client_id, uri, token))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)

    async def drain(self) -> None:
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)

    async def _post(self, client_id: str, uri: str, token: str) -> None:
        target = await _pin_public_address(uri, self._allowed)
        if target is None:
            log.warning("logout.backchannel_blocked", client_id=client_id)
            return
        pinned_url, host_header, sni = target
        async with self._limit:
            try:
                async with httpx.AsyncClient(timeout=POST_TIMEOUT, follow_redirects=False) as http:
                    response = await http.post(
                        pinned_url,
                        data={"logout_token": token},
                        headers={"Host": host_header},
                        extensions={"sni_hostname": sni} if sni else {},
                    )
                log.info("logout.backchannel", client_id=client_id, status=response.status_code)
            except httpx.HTTPError:
                log.warning("logout.backchannel_failed", client_id=client_id)


async def _pin_public_address(
    uri: str, allowed: tuple[IPNetwork, ...] = ()
) -> tuple[str, str, str | None] | None:
    """Resolve once, refuse internal answers, and connect to the address we checked.

    Connecting to the vetted IP (with the original Host header and TLS server name) closes the
    DNS-rebinding window between a check and a second lookup. Loopback is allowed over plain
    http for local development only, and `allowed` lists internal networks the operator has
    decided the IdP may call (the apps' service addresses inside a cluster or compose network).
    """
    parts = urlsplit(uri)
    host = parts.hostname or ""
    port = parts.port or (443 if parts.scheme == "https" else 80)
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return None
    chosen: str | None = None
    for info in infos:
        addr = ipaddress.ip_address(info[4][0])
        loopback_ok = addr.is_loopback and parts.scheme == "http"
        if any(addr in network for network in allowed):
            chosen = chosen or str(addr)
            continue
        if not loopback_ok and (
            addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved
        ):
            return None  # one internal answer taints the name
        chosen = chosen or str(addr)
    if chosen is None:
        return None
    literal = f"[{chosen}]" if ":" in chosen else chosen
    path = parts.path or "/"
    pinned = f"{parts.scheme}://{literal}:{port}{path}" + (f"?{parts.query}" if parts.query else "")
    return pinned, parts.netloc, host if parts.scheme == "https" else None


def parse_networks(value: str) -> tuple[IPNetwork, ...]:
    return tuple(ip_network(n.strip(), strict=False) for n in value.split(",") if n.strip())


async def _is_public_target(uri: str) -> bool:
    return await _pin_public_address(uri) is not None

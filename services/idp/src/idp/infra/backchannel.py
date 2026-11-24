"""Delivery of OIDC Back-Channel Logout tokens (spec §10.7). Best effort, never blocks logout."""

import asyncio
import ipaddress
import socket
from urllib.parse import urlsplit

import httpx
import structlog

log = structlog.get_logger()
POST_TIMEOUT = 3.0
MAX_CONCURRENT = 10


class BackchannelNotifier:
    def __init__(self) -> None:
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
        if not await _is_public_target(uri):
            log.warning("logout.backchannel_blocked", client_id=client_id)
            return
        async with self._limit:
            try:
                async with httpx.AsyncClient(timeout=POST_TIMEOUT, follow_redirects=False) as http:
                    response = await http.post(uri, data={"logout_token": token})
                log.info("logout.backchannel", client_id=client_id, status=response.status_code)
            except httpx.HTTPError:
                log.warning("logout.backchannel_failed", client_id=client_id)


async def _is_public_target(uri: str) -> bool:
    """Resolve at send time (not only at registration) and refuse internal addresses (SSRF).
    Loopback stays allowed over plain http for local development. A DNS answer can still change
    between this check and the connection (rebinding): pin the IP or use an egress proxy."""
    parts = urlsplit(uri)
    host = parts.hostname or ""
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, parts.port or 443, type=socket.SOCK_STREAM)
    except OSError:
        return False
    for info in infos:
        addr = ipaddress.ip_address(info[4][0])
        if addr.is_loopback and parts.scheme == "http":
            continue
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
            return False
    return True

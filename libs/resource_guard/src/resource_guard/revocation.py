"""Revocation modes for resource servers (spec §12.3.1): none (stateless), denylist, introspect.

`none` is the default and needs nothing. A checker fails closed: if it cannot answer, the token
is refused, so an outage of the revocation source never turns into silent acceptance.
"""

from collections.abc import Awaitable, Callable
from typing import Protocol

import httpx

from resource_guard.principal import Principal

INTROSPECT_TIMEOUT = 3.0


class RevocationChecker(Protocol):
    async def is_revoked(self, principal: Principal, token: str) -> bool: ...


class DenylistChecker:
    """Looks up `deny:jti:{jti}` and `deny:sid:{sid}` (the IdP writes them, Redis stores them)."""

    def __init__(self, is_denied: Callable[[str], Awaitable[bool]]) -> None:
        self._is_denied = is_denied

    async def is_revoked(self, principal: Principal, token: str) -> bool:
        if principal.jti and await self._is_denied(f"deny:jti:{principal.jti}"):
            return True
        if principal.sid and await self._is_denied(f"deny:sid:{principal.sid}"):
            return True
        return await self._is_denied(f"deny:client:{principal.client_id}")


class IntrospectionChecker:
    """Asks the IdP's RFC 7662 endpoint on every request: strongest, costs a round trip."""

    def __init__(self, url: str, client_id: str, client_secret: str) -> None:
        self._url, self._auth = url, (client_id, client_secret)

    async def is_revoked(self, principal: Principal, token: str) -> bool:
        async with httpx.AsyncClient(timeout=INTROSPECT_TIMEOUT) as client:
            response = await client.post(self._url, data={"token": token}, auth=self._auth)
            response.raise_for_status()
            return response.json().get("active") is not True

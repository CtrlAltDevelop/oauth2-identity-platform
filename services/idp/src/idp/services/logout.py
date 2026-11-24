"""RP-Initiated Logout request handling (OIDC RP-Initiated Logout 1.0, spec §10.7)."""

from dataclasses import dataclass
from typing import Any, cast

from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwk import KeySet, KeySetSerialization

from idp.domain.entities import Client
from idp.infra.db.repositories import ClientRepository, KeyRepository

ALGS = ["ES256", "RS256"]
MAX_HINT_LENGTH = 4096


@dataclass(frozen=True)
class LogoutRequest:
    client: Client | None
    sid: str | None
    redirect_uri: str | None  # only ever a value registered by the client
    state: str | None


class LogoutService:
    def __init__(self, clients: ClientRepository, keys: KeyRepository, issuer: str) -> None:
        self._clients, self._keys, self._issuer = clients, keys, issuer

    async def interpret(
        self, id_token_hint: str | None, redirect_uri: str | None, state: str | None
    ) -> LogoutRequest:
        """A bad hint is ignored, never trusted: the user can still sign out, just no redirect."""
        claims = await self._read_hint(id_token_hint) if id_token_hint else None
        if claims is None:
            return LogoutRequest(None, None, None, None)
        client = await self._clients.get_by_client_id(str(claims.get("aud")))
        if client is None or not client.is_active:
            return LogoutRequest(None, None, None, None)
        allowed = redirect_uri if redirect_uri in client.post_logout_redirect_uris else None
        return LogoutRequest(client, str(claims.get("sid") or "") or None, allowed, state)

    async def _read_hint(self, token: str) -> dict[str, Any] | None:
        if len(token) > MAX_HINT_LENGTH:
            return None
        try:
            keyset = KeySet.import_key_set(
                cast(KeySetSerialization, {"keys": await self._keys.list_public_jwks()})
            )
            decoded = jwt.decode(token, keyset, algorithms=ALGS)
            # signature and issuer only: an expired id_token is a normal logout hint (spec says so)
            jwt.JWTClaimsRegistry(iss={"essential": True, "value": self._issuer}).validate(
                decoded.claims
            )
        except (JoseError, ValueError, KeyError):
            return None
        return dict(decoded.claims)

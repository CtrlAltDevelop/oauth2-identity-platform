"""Token revocation (RFC 7009) and introspection (RFC 7662), spec §9.1 and §12.3.1."""

import time
from datetime import UTC, datetime
from typing import Any, cast

from joserfc import jws, jwt
from joserfc.errors import JoseError
from joserfc.jwk import KeySet, KeySetSerialization

from idp.domain.entities import Client
from idp.infra.db.repos_auth import RefreshTokenRepository, SessionRepository
from idp.infra.db.repositories import KeyRepository, ResourceRepository
from idp.infra.denylist import Denylist, client_key, jti_key, sid_key
from idp.services.keys import ACCESS_TOKEN_TYP

INACTIVE: dict[str, Any] = {"active": False}
ALGS = ["ES256", "RS256"]
CLOCK_SKEW = 30
INTROSPECTED_CLAIMS = (
    "sub", "aud", "iss", "iat", "nbf", "exp", "jti", "sid", "client_id", "act", "cnf",
)  # fmt: skip


class AccessTokenDecoder:
    """Verifies our own access tokens (signature, iss, exp, typ). The audience is any resource."""

    def __init__(self, keys: KeyRepository, issuer: str) -> None:
        self._keys, self._issuer = keys, issuer

    async def decode(self, token: str) -> dict[str, Any] | None:
        try:
            header = jws.extract_compact(token.encode()).protected
            typ = header.get("typ")
            if not isinstance(typ, str) or typ.lower() != ACCESS_TOKEN_TYP:
                return None
            if header.get("alg") not in ALGS or not header.get("kid"):
                return None
            keyset = KeySet.import_key_set(
                cast(KeySetSerialization, {"keys": await self._keys.list_public_jwks()})
            )
            decoded = jwt.decode(token, keyset, algorithms=ALGS)
            jwt.JWTClaimsRegistry(
                leeway=CLOCK_SKEW,
                iss={"essential": True, "value": self._issuer},
                exp={"essential": True},
                jti={"essential": True},
                client_id={"essential": True},
            ).validate(decoded.claims)
        except (JoseError, ValueError, KeyError, UnicodeError):
            return None
        return dict(decoded.claims)


async def serves_audience(
    client: Client, claims: dict[str, Any], resources: ResourceRepository
) -> bool:
    """The client the token was issued to, or an explicitly registered resource server of the
    token's audience. Merely holding a scope on the API does not make a client its server."""
    del resources  # kept for callers; the binding now lives on the client
    return claims["client_id"] == client.client_id or str(claims.get("aud")) in client.serves


def _looks_like_jwt(token: str) -> bool:
    return token.count(".") == 2


class RevocationService:
    def __init__(  # noqa: PLR0913 - collaborators are explicit
        self,
        refresh: RefreshTokenRepository,
        sessions: SessionRepository,
        resources: ResourceRepository,
        denylist: Denylist,
        decoder: AccessTokenDecoder,
    ) -> None:
        self._refresh, self._sessions, self._resources = refresh, sessions, resources
        self._denylist, self._decoder = denylist, decoder

    async def revoke(self, client: Client, token: str) -> None:
        """Always silent: the caller learns nothing about whether the token existed."""
        now = datetime.now(UTC)
        if not _looks_like_jwt(token):
            grant = await self._refresh.find(token)
            if grant is not None and grant.client_id == client.client_id:
                await self._refresh.revoke_family(grant.family_id, now)
            return
        claims = await self._decoder.decode(token)
        if claims is not None and claims["client_id"] == client.client_id:
            ttl = int(claims["exp"] - time.time()) + CLOCK_SKEW
            await self._denylist.deny(jti_key(str(claims["jti"])), ttl)

    async def introspect(self, client: Client, token: str) -> dict[str, Any]:
        if not _looks_like_jwt(token):
            return await self._introspect_refresh(client, token)
        claims = await self._decoder.decode(token)
        if claims is None or not await self._may_introspect(client, claims):
            return INACTIVE
        if await self._denylist.is_denied(jti_key(str(claims["jti"]))):
            return INACTIVE
        sid = claims.get("sid")
        if sid and await self._denylist.is_denied(sid_key(str(sid))):
            return INACTIVE
        if await self._denylist.is_denied(client_key(str(claims["client_id"]))):
            return INACTIVE
        body = {k: claims[k] for k in INTROSPECTED_CLAIMS if k in claims}
        return {"active": True, "token_type": "Bearer", "scope": claims.get("scope", ""), **body}  # nosec

    async def _may_introspect(self, client: Client, claims: dict[str, Any]) -> bool:
        return await serves_audience(client, claims, self._resources)

    async def _introspect_refresh(self, client: Client, token: str) -> dict[str, Any]:
        now = datetime.now(UTC)
        grant = await self._refresh.find(token)
        if (
            grant is None
            or grant.client_id != client.client_id
            or grant.used_at is not None
            or grant.revoked_at is not None
            or now >= min(grant.expires_at, grant.idle_expires_at)
        ):
            return INACTIVE
        return {
            "active": True,
            "token_type": "refresh_token",  # nosec
            "scope": " ".join(grant.scopes),
            "client_id": grant.client_id,
            "sub": str(grant.user_id),
            "exp": int(grant.expires_at.timestamp()),
        }

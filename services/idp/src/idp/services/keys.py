from datetime import UTC, datetime
from typing import Any

from joserfc import jwt
from joserfc.jwk import Key

from idp.infra.crypto.keystore import SigningKey, generate_signing_key, load_private_key
from idp.infra.db.repositories import KeyRepository

ACCESS_TOKEN_TYP = "at+jwt"  # noqa: S105  # nosec B105 - JWT media type, not a secret


class PrivateKeyCache:
    """Decrypted signing keys by kid, kept in process memory only."""

    def __init__(self) -> None:
        self._keys: dict[str, Key] = {}

    def get(self, signing_key: SigningKey, master_key: bytes) -> Key:
        if signing_key.kid not in self._keys:
            self._keys[signing_key.kid] = load_private_key(signing_key, master_key)
        return self._keys[signing_key.kid]


class KeyService:
    def __init__(self, repo: KeyRepository, master_key: bytes, cache: PrivateKeyCache) -> None:
        self._repo = repo
        self._master_key = master_key
        self._cache = cache

    async def ensure_active_key(self) -> SigningKey:
        # ponytail: two replicas booting together may both create a key; both stay valid
        # in the JWKS, rotation (Phase 8) retires the extra one.
        active = await self._repo.get_active()
        if active is not None:
            return active
        created = generate_signing_key(self._master_key)
        await self._repo.add(created)
        return created

    async def rotate(self) -> SigningKey:
        """New key becomes active; the old one stays in the JWKS as `retired` until its
        tokens have expired (spec §8.5)."""
        now = datetime.now(UTC)
        previous = await self._repo.get_active()
        if previous is not None:
            await self._repo.set_status(previous.kid, "retired", now)
        created = generate_signing_key(self._master_key)
        await self._repo.add(created)
        return created

    async def revoke(self, kid: str) -> bool:
        """Emergency revoke: out of the JWKS at once. Revoking the active key rotates first."""
        active = await self._repo.get_active()
        if active is not None and active.kid == kid:
            await self.rotate()
        return await self._repo.set_status(kid, "revoked", datetime.now(UTC))

    async def jwks(self) -> dict[str, list[dict[str, object]]]:
        return {"keys": await self._repo.list_public_jwks()}

    async def sign_access_token(self, claims: dict[str, Any]) -> str:
        key = await self.ensure_active_key()
        private = self._cache.get(key, self._master_key)
        header = {"alg": key.alg, "typ": ACCESS_TOKEN_TYP, "kid": key.kid}
        return jwt.encode(header, claims, private, algorithms=[key.alg])

    async def sign_id_token(self, claims: dict[str, Any]) -> str:
        return await self.sign_jwt(claims, "JWT")

    async def sign_jwt(self, claims: dict[str, Any], typ: str) -> str:
        key = await self.ensure_active_key()
        private = self._cache.get(key, self._master_key)
        header = {"alg": key.alg, "typ": typ, "kid": key.kid}
        return jwt.encode(header, claims, private, algorithms=[key.alg])

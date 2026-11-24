import base64
import json
from datetime import UTC, datetime
from typing import Any

from joserfc import jwt
from joserfc.jwk import Key

from idp.infra.crypto.keystore import SigningKey, generate_signing_key, load_private_key
from idp.infra.crypto.vault import VaultTransit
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


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class KeyService:
    def __init__(
        self,
        repo: KeyRepository,
        master_key: bytes,
        cache: PrivateKeyCache,
        vault: VaultTransit | None = None,
    ) -> None:
        self._repo = repo
        self._master_key = master_key
        self._cache = cache
        self._vault = vault  # when set, signing happens inside Vault and no key is stored here

    async def ensure_active_key(self) -> SigningKey:
        # ponytail: two replicas booting together may both create a key; both stay valid
        # in the JWKS, rotation (Phase 8) retires the extra one.
        active = await self._repo.get_active()
        if active is not None:
            return active
        created = await self._new_key()
        await self._repo.add(created)
        return created

    async def _new_key(self, rotate: bool = False) -> SigningKey:
        if self._vault is None:
            return generate_signing_key(self._master_key)
        version = await self._vault.rotate() if rotate else await self._vault.latest_version()
        return SigningKey(
            kid=self._vault.kid(version),
            alg="ES256",
            public_jwk=await self._vault.public_jwk(version),
            private_key_enc=b"",  # nothing to protect here: the key lives in Vault
        )

    async def rotate(self) -> SigningKey:
        """New key becomes active; the old one stays in the JWKS as `retired` until its
        tokens have expired (spec §8.5)."""
        now = datetime.now(UTC)
        previous = await self._repo.get_active()
        if previous is not None:
            await self._repo.set_status(previous.kid, "retired", now)
        created = await self._new_key(rotate=True)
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
        return await self.sign_jwt(claims, ACCESS_TOKEN_TYP)

    async def sign_id_token(self, claims: dict[str, Any]) -> str:
        return await self.sign_jwt(claims, "JWT")

    async def sign_jwt(self, claims: dict[str, Any], typ: str) -> str:
        key = await self.ensure_active_key()
        header = {"alg": key.alg, "typ": typ, "kid": key.kid}
        if self._vault is not None:
            return await self._sign_in_vault(self._vault, header, claims, key.kid)
        private = self._cache.get(key, self._master_key)
        return jwt.encode(header, claims, private, algorithms=[key.alg])

    @staticmethod
    async def _sign_in_vault(
        vault: VaultTransit, header: dict[str, Any], claims: dict[str, Any], kid: str
    ) -> str:
        """Compact JWS assembled here; only the signature comes from Vault."""
        signing_input = (
            _b64(json.dumps(header, separators=(",", ":")).encode())
            + "."
            + _b64(json.dumps(claims, separators=(",", ":")).encode())
        )
        signature = await vault.sign(VaultTransit.version_of(kid), signing_input.encode())
        return f"{signing_input}.{_b64(signature)}"

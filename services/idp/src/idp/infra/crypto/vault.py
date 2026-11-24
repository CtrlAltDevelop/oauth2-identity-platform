"""HashiCorp Vault Transit as a signing backend: the private key never leaves Vault (spec §29.2).

Uses Transit's documented API for an `ecdsa-p256` key: read the public key, sign with
`marshaling_algorithm=jws` (so the result is the raw r||s a JWS wants), rotate to a new key
version. Each version is one `kid` (`vault-<key>-v<N>`), so IdP-side rotation maps onto
Vault's own versioning. Only exercised against a mock of that API in this repo.
"""

import base64
from typing import Any

import httpx
from joserfc.jwk import ECKey

TIMEOUT = 5.0


class VaultError(Exception):
    """Vault did not answer as expected. Callers treat signing as failed (fail closed)."""


def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


class VaultTransit:
    def __init__(
        self,
        addr: str,
        token: str,
        key_name: str,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._base = addr.rstrip("/")
        self._headers = {"X-Vault-Token": token}
        self._key = key_name
        self._transport = transport

    def kid(self, version: int) -> str:
        return f"vault-{self._key}-v{version}"

    @staticmethod
    def version_of(kid: str) -> int:
        return int(kid.rsplit("-v", 1)[1])

    async def _call(
        self, method: str, path: str, body: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=TIMEOUT, transport=self._transport) as http:
                response = await http.request(
                    method, f"{self._base}/v1/transit/{path}", headers=self._headers, json=body
                )
            response.raise_for_status()
            return dict(response.json()["data"])
        except (httpx.HTTPError, KeyError, ValueError) as exc:
            raise VaultError("vault request failed") from exc

    async def latest_version(self) -> int:
        data = await self._call("GET", f"keys/{self._key}")
        if data.get("type") != "ecdsa-p256":
            raise VaultError("the transit key must be type ecdsa-p256")
        return int(data["latest_version"])

    async def public_jwk(self, version: int) -> dict[str, Any]:
        data = await self._call("GET", f"keys/{self._key}")
        pem = data["keys"][str(version)]["public_key"]
        key = ECKey.import_key(
            pem, parameters={"kid": self.kid(version), "use": "sig", "alg": "ES256"}
        )
        return dict(key.as_dict(private=False))

    async def sign(self, version: int, signing_input: bytes) -> bytes:
        data = await self._call(
            "POST",
            f"sign/{self._key}/sha2-256",
            {
                "input": base64.b64encode(signing_input).decode(),
                "key_version": version,
                "marshaling_algorithm": "jws",
            },
        )
        signature = str(data["signature"]).rsplit(":", 1)[-1]  # "vault:v1:<jws signature>"
        raw = _unb64(signature)
        if len(raw) != 64:  # noqa: PLR2004 - ES256 is r||s, 32 bytes each
            raise VaultError("unexpected signature length")
        return raw

    async def rotate(self) -> int:
        await self._call("POST", f"keys/{self._key}/rotate")
        return await self.latest_version()

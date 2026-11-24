"""Test helpers for services that use resource_guard: a fake IdP that mints access tokens."""

import secrets
import time
from typing import Any

from joserfc import jwt
from joserfc.jwk import ECKey


class FakeIssuer:
    def __init__(self, issuer: str = "http://idp.test", kid: str = "test-key") -> None:
        self.issuer = issuer
        self.kid = kid
        self.key = ECKey.generate_key(
            "P-256", parameters={"kid": kid, "use": "sig", "alg": "ES256"}
        )
        self.fetch_count = 0

    def jwks(self) -> dict[str, Any]:
        return {"keys": [self.key.as_dict(private=False)]}

    async def fetch(self) -> dict[str, Any]:
        self.fetch_count += 1
        return self.jwks()

    def mint(
        self,
        audience: str = "orders-api",
        scope: str = "orders:read",
        sub: str = "svc",
        header: dict[str, Any] | None = None,
        key: Any = None,
        **claims: Any,
    ) -> str:
        now = int(time.time())
        body: dict[str, Any] = {
            "iss": self.issuer,
            "sub": sub,
            "aud": audience,
            "client_id": sub,
            "scope": scope,
            "iat": now,
            "nbf": now,
            "exp": now + 300,
            "jti": secrets.token_urlsafe(8),
            "sub_type": "client",
            **claims,
        }
        body = {k: v for k, v in body.items() if v is not None}  # pass None to drop a claim
        head = {"alg": "ES256", "typ": "at+jwt", "kid": self.kid, **(header or {})}
        head = {k: v for k, v in head.items() if v is not None}
        return jwt.encode(head, body, key or self.key, algorithms=["ES256", "RS256", "HS256"])

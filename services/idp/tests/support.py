import secrets
import time
from dataclasses import dataclass
from typing import Any

from joserfc import jwt
from joserfc.jwk import ECKey

SECRET = "s3cret-value-for-tests"
ISSUER = "http://idp.test"


@dataclass(frozen=True)
class Seeded:
    secret: str
    assertion_key: ECKey


def make_assertion(key: Any, client_id: str = "jwt-client", **overrides: Any) -> str:
    now = int(time.time())
    claims = {
        "iss": client_id,
        "sub": client_id,
        "aud": f"{ISSUER}/token",
        "iat": now,
        "exp": now + 60,
        "jti": secrets.token_urlsafe(8),
        **overrides,
    }
    claims = {k: v for k, v in claims.items() if v is not None}
    return jwt.encode({"alg": "ES256", "kid": "client-key"}, claims, key, algorithms=["ES256"])

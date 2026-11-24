"""DPoP proofs (RFC 9449). The private key stays in this object; the server sees proofs only."""

import base64
import hashlib
import secrets
import time
from typing import Any

from joserfc import jwt
from joserfc.jwk import ECKey


class DpopKey:
    def __init__(self, key: ECKey | None = None) -> None:
        self._key = key or ECKey.generate_key("P-256")

    @property
    def thumbprint(self) -> str:
        return str(self._key.thumbprint())  # what the server binds tokens to (`cnf.jkt`)

    def proof(
        self, method: str, url: str, nonce: str | None = None, access_token: str | None = None
    ) -> str:
        """One proof per request: a fresh `jti`, the method and URL it is for, and, when calling
        an API, a hash of the access token (`ath`). Use the server's nonce when it asked for one."""
        claims: dict[str, Any] = {
            "jti": secrets.token_urlsafe(12),
            "htm": method.upper(),
            "htu": url.split("?", 1)[0].split("#", 1)[0],
            "iat": int(time.time()),
        }
        if nonce:
            claims["nonce"] = nonce
        if access_token:
            digest = hashlib.sha256(access_token.encode()).digest()
            claims["ath"] = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
        header = {"typ": "dpop+jwt", "alg": "ES256", "jwk": self._key.as_dict(private=False)}
        return jwt.encode(header, claims, self._key, algorithms=["ES256"])

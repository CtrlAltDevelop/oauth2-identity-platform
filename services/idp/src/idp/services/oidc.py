"""OpenID Connect claims: id_token (Core §2) and /userinfo (Core §5.3), by granted scope."""

import base64
import hashlib
import time
from typing import Any

from idp.domain.entities import RefreshGrant, User

OIDC_RESOURCE = "idp-oidc"  # audience of the built-in OIDC scopes when no API resource is asked
OIDC_SCOPES = frozenset({"openid", "profile", "email"})
ID_TOKEN_TTL = 300


def user_claims(user: User, scopes: frozenset[str] | tuple[str, ...]) -> dict[str, Any]:
    granted = set(scopes)
    claims: dict[str, Any] = {"sub": str(user.id)}
    if "profile" in granted:
        claims["name"] = user.display_name
    if "email" in granted:
        claims["email"] = user.email
        claims["email_verified"] = user.email_verified
    return claims


def at_hash(access_token: str) -> str:
    """Left half of SHA-256(access_token), base64url (Core §3.1.3.6)."""
    digest = hashlib.sha256(access_token.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest[: len(digest) // 2]).rstrip(b"=").decode()


def id_token_claims(  # noqa: PLR0913
    issuer: str,
    client_id: str,
    user: User,
    grant: RefreshGrant,
    access_token: str,
    nonce: str | None,
) -> dict[str, Any]:
    iat = int(time.time())
    claims: dict[str, Any] = {
        "iss": issuer,
        "aud": client_id,
        "iat": iat,
        "exp": iat + ID_TOKEN_TTL,
        "auth_time": int(grant.auth_time.timestamp()),
        "sid": grant.session_id,
        "acr": grant.acr,
        "amr": list(grant.amr),
        "at_hash": at_hash(access_token),
        "tenant": user.tenant_id,
        **user_claims(user, grant.scopes),
    }
    if nonce:
        claims["nonce"] = nonce
    return claims

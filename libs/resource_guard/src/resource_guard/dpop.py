"""DPoP proof verification (RFC 9449 §4.3), shared by the IdP and by resource servers.

Fails closed: any problem raises `DpopError`, and the reason stays internal.
"""

import base64
import hashlib
import hmac
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from joserfc import jws, jwt
from joserfc.errors import JoseError
from joserfc.jwk import ECKey, Key, RSAKey

DPOP_TYP = "dpop+jwt"
DPOP_ALGS = ["ES256", "RS256"]
IAT_WINDOW = 60  # seconds either side; proofs are for single requests
REPLAY_TTL = 2 * IAT_WINDOW
MAX_PROOF_LENGTH = 8192
PRIVATE_KEY_FIELDS = ("d", "p", "q", "dp", "dq", "qi", "k")

ReplayClaim = Callable[[str, int], Awaitable[bool]]  # True the first time a key is seen


class DpopError(Exception):
    """The proof is not acceptable. `reason` is for logs, never for the caller."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class VerifiedProof:
    jkt: str
    jti: str
    nonce: str | None


def access_token_hash(token: str) -> str:
    return (
        base64.urlsafe_b64encode(hashlib.sha256(token.encode("ascii")).digest())
        .rstrip(b"=")
        .decode()
    )


def normalise_htu(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}{parts.path}"


def _proof_key(header: dict[str, Any]) -> Key:
    jwk = header.get("jwk")
    if not isinstance(jwk, dict) or any(field in jwk for field in PRIVATE_KEY_FIELDS):
        raise DpopError("bad_jwk")
    try:
        if jwk.get("kty") == "EC":
            return ECKey.import_key(jwk)
        if jwk.get("kty") == "RSA":
            return RSAKey.import_key(jwk)
    except (JoseError, ValueError, KeyError) as exc:
        raise DpopError("bad_jwk") from exc
    raise DpopError("unsupported_kty")


async def verify_proof(  # noqa: PLR0913 - the inputs RFC 9449 names
    proof: str,
    method: str,
    url: str,
    replay_claim: ReplayClaim,
    access_token: str | None = None,
    expected_jkt: str | None = None,
) -> VerifiedProof:
    if len(proof) > MAX_PROOF_LENGTH:
        raise DpopError("too_large")
    try:
        header = jws.extract_compact(proof.encode()).protected
        if str(header.get("typ", "")).lower() != DPOP_TYP or header.get("alg") not in DPOP_ALGS:
            raise DpopError("bad_header")
        key = _proof_key(header)
        claims = jwt.decode(proof, key, algorithms=DPOP_ALGS).claims
    except (JoseError, ValueError, UnicodeError) as exc:
        raise DpopError("bad_signature_or_format") from exc
    _check_claims(claims, method, url, access_token)
    jkt = key.thumbprint()
    if expected_jkt is not None and not hmac.compare_digest(jkt, expected_jkt):
        raise DpopError("jkt_mismatch")
    jti = str(claims["jti"])
    if not await replay_claim(f"dpop:{jkt}:{jti}", REPLAY_TTL):
        raise DpopError("replay")
    nonce = claims.get("nonce")
    return VerifiedProof(jkt, jti, nonce if isinstance(nonce, str) else None)


def _check_claims(claims: dict[str, Any], method: str, url: str, access_token: str | None) -> None:
    jti, iat = claims.get("jti"), claims.get("iat")
    if not isinstance(jti, str) or not jti:
        raise DpopError("missing_jti")
    if not isinstance(iat, int | float) or isinstance(iat, bool):
        raise DpopError("missing_iat")
    if abs(time.time() - iat) > IAT_WINDOW:
        raise DpopError("stale_iat")
    if claims.get("htm") != method.upper():
        raise DpopError("htm_mismatch")
    htu = claims.get("htu")
    if not isinstance(htu, str) or normalise_htu(htu) != normalise_htu(url):
        raise DpopError("htu_mismatch")
    if access_token is not None:
        ath = claims.get("ath")
        if not isinstance(ath, str) or not hmac.compare_digest(
            ath, access_token_hash(access_token)
        ):
            raise DpopError("ath_mismatch")

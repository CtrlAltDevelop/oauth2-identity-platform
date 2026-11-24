"""PKCE S256 verification (RFC 7636)."""

import base64
import hashlib
import hmac
import re

VERIFIER_RE = re.compile(r"^[A-Za-z0-9\-._~]{43,128}$")  # RFC 7636 §4.1


def challenge_for(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def verifier_matches(verifier: str, challenge: str) -> bool:
    if not VERIFIER_RE.match(verifier):
        return False
    return hmac.compare_digest(challenge_for(verifier), challenge)

import base64
import hashlib
import secrets

VERIFIER_BYTES = 48  # 64 characters, inside RFC 7636's 43..128


def pkce_pair() -> tuple[str, str]:
    """(code_verifier, S256 code_challenge). Keep the verifier; send the challenge."""
    verifier = secrets.token_urlsafe(VERIFIER_BYTES)
    digest = hashlib.sha256(verifier.encode()).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode()

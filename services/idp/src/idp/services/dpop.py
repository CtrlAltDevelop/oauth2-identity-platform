"""DPoP at the token endpoint (RFC 9449): proof check plus server-provided nonces (§8)."""

import base64
import hashlib
import hmac
import time

from resource_guard.dpop import DpopError, ReplayClaim, verify_proof

from idp.domain.errors import InvalidDpopProof, UseDpopNonce

NONCE_WINDOW = 300  # seconds a nonce stays current; the previous one is accepted too (§7.2)


class DpopNonces:
    """Stateless nonces: HMAC of the time window under a key derived from the master key.

    Nothing to store, nothing to share between replicas, and an attacker cannot predict them.
    """

    def __init__(self, master_key: bytes) -> None:
        self._key = hmac.new(master_key, b"dpop-nonce-v1", hashlib.sha256).digest()

    def _nonce(self, window: int) -> str:
        mac = hmac.new(self._key, str(window).encode(), hashlib.sha256).digest()
        return base64.urlsafe_b64encode(mac[:16]).rstrip(b"=").decode()

    def current(self) -> str:
        return self._nonce(int(time.time()) // NONCE_WINDOW)

    def is_valid(self, nonce: str | None) -> bool:
        if not nonce:
            return False
        window = int(time.time()) // NONCE_WINDOW
        return any(hmac.compare_digest(nonce, self._nonce(w)) for w in (window, window - 1))


async def token_request_jkt(
    proofs: list[str], url: str, replay: ReplayClaim, nonces: DpopNonces
) -> str | None:
    """Returns the proof key's thumbprint, None when the client sent no proof.

    Raises `invalid_dpop_proof`, or `use_dpop_nonce` carrying the nonce to retry with.
    """
    if not proofs:
        return None
    if len(proofs) != 1:
        raise InvalidDpopProof("Send exactly one DPoP proof", reason="multiple_proofs")
    try:
        proof = await verify_proof(proofs[0], "POST", url, replay)
    except DpopError as exc:
        raise InvalidDpopProof("Invalid DPoP proof", reason=exc.reason) from None
    if not nonces.is_valid(proof.nonce):
        raise UseDpopNonce(
            "Retry with the server-provided nonce",
            headers={"DPoP-Nonce": nonces.current()},
            reason="nonce_missing_or_stale",
        )
    return proof.jkt

"""FastAPI dependencies: authenticate the caller and enforce scopes."""

import logging
import time
from collections.abc import Awaitable, Callable
from typing import Any

import httpx
from fastapi import HTTPException, Request

from resource_guard.dpop import DpopError, ReplayClaim, verify_proof
from resource_guard.jwks import Fetcher, JwksCache
from resource_guard.mtls import thumbprint_from_header
from resource_guard.principal import Principal
from resource_guard.revocation import RevocationChecker
from resource_guard.verifier import InvalidTokenError, TokenVerifier

log = logging.getLogger(__name__)
FETCH_TIMEOUT = 5.0
BEARER = "bearer"
DPOP = "dpop"
DPOP_CHALLENGE = 'DPoP algs="ES256 RS256"'


def _unauthorized(error: str | None = None, dpop: bool = False) -> HTTPException:
    if dpop:
        challenge = f'DPoP error="{error}", algs="ES256 RS256"'
    else:
        bearer = "Bearer" if error is None else f'Bearer error="{error}"'
        challenge = f"{bearer}, {DPOP_CHALLENGE}"
    return HTTPException(
        status_code=401, detail="Unauthorized", headers={"WWW-Authenticate": challenge}
    )


def _step_up(acr: str) -> HTTPException:
    challenge = f'Bearer error="insufficient_user_authentication", acr_values="{acr}"'
    return HTTPException(
        status_code=401, detail="Unauthorized", headers={"WWW-Authenticate": challenge}
    )


def _forbidden(missing: tuple[str, ...]) -> HTTPException:
    challenge = f'Bearer error="insufficient_scope", scope="{" ".join(missing)}"'
    return HTTPException(
        status_code=403, detail="Forbidden", headers={"WWW-Authenticate": challenge}
    )


class ResourceGuard:
    def __init__(
        self,
        verifier: TokenVerifier,
        revocation: RevocationChecker | None = None,
        dpop_replay: ReplayClaim | None = None,
        public_url: str | None = None,
        mtls_cert_header: str | None = None,
    ) -> None:
        self._mtls_header = mtls_cert_header
        self._verifier = verifier
        self._revocation = revocation
        self._replay = dpop_replay or InMemoryReplay().claim
        self._public_url = public_url.rstrip("/") if public_url else None

    async def principal(self, request: Request) -> Principal:
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        if not token:
            raise _unauthorized()
        scheme = scheme.lower()
        if scheme not in (BEARER, DPOP):
            raise _unauthorized("invalid_token")
        try:
            principal = await self._verifier.verify(token.strip())
        except InvalidTokenError:
            raise _unauthorized("invalid_token") from None
        await self._check_binding(request, principal, scheme, token.strip())
        await self._check_revocation(principal, token.strip())
        return principal

    async def _check_binding(
        self, request: Request, principal: Principal, scheme: str, token: str
    ) -> None:
        """A key-bound token is only good with a proof from that key, and never as a Bearer."""
        if principal.x5t is not None:
            self._check_certificate(request, principal.x5t)
        if principal.jkt is None:
            if principal.x5t is not None:
                return  # certificate-bound only: Bearer scheme is how RFC 8705 presents it
            if scheme == DPOP:
                raise _unauthorized("invalid_token", dpop=True)
            return
        proofs = request.headers.getlist("dpop")
        if scheme != DPOP or len(proofs) != 1:
            raise _unauthorized("invalid_token" if scheme != DPOP else "invalid_dpop_proof", True)
        base = self._public_url or f"{request.url.scheme}://{request.url.netloc}"
        try:
            await verify_proof(
                proofs[0],
                request.method,
                base + request.url.path,
                self._replay,
                access_token=token,
                expected_jkt=principal.jkt,
            )
        except DpopError as exc:
            log.warning("dpop proof rejected: %s", exc.reason)
            raise _unauthorized("invalid_dpop_proof", dpop=True) from None

    def _check_certificate(self, request: Request, thumbprint: str) -> None:
        """RFC 8705 §3: the certificate on this connection must be the one the token names.
        Without a configured header (no trusted proxy) a bound token is refused: fail closed."""
        presented = request.headers.get(self._mtls_header) if self._mtls_header else None
        if thumbprint_from_header(presented) != thumbprint:
            raise _unauthorized("invalid_token")

    async def _check_revocation(self, principal: Principal, token: str) -> None:
        if self._revocation is None:
            return
        try:
            revoked = await self._revocation.is_revoked(principal, token)
        except Exception:  # fail closed: no answer is not "not revoked"
            log.warning("revocation check failed", exc_info=True)
            revoked = True
        if revoked:
            raise _unauthorized("invalid_token")

    def require_scopes(
        self, *required: str, acr: str | None = None
    ) -> Callable[[Request], Awaitable[Principal]]:
        """With `acr`, the token must come from a sign-in at that level (step-up, spec §11.5);
        otherwise 401 `insufficient_user_authentication` tells the client to repeat the flow
        with `acr_values`."""

        async def dependency(request: Request) -> Principal:
            principal = await self.principal(request)
            if not set(required) <= principal.scopes:
                raise _forbidden(required)
            if acr is not None and principal.acr != acr:
                raise _step_up(acr)
            return principal

        return dependency


def build_guard(  # noqa: PLR0913
    issuer: str,
    audience: str,
    jwks_url: str,
    fetch: Fetcher | None = None,
    revocation: RevocationChecker | None = None,
    dpop_replay: ReplayClaim | None = None,
    public_url: str | None = None,
    mtls_cert_header: str | None = None,
) -> ResourceGuard:
    async def default_fetch() -> dict[str, Any]:
        async with httpx.AsyncClient(timeout=FETCH_TIMEOUT) as client:
            response = await client.get(jwks_url)
            response.raise_for_status()
            return dict(response.json())

    return ResourceGuard(
        TokenVerifier(issuer, audience, JwksCache(fetch or default_fetch)),
        revocation,
        dpop_replay,
        public_url,
        mtls_cert_header,
    )


class InMemoryReplay:
    """Proof replay store for one process. Use a shared store (Redis) with several replicas."""

    def __init__(self) -> None:
        self._seen: dict[str, float] = {}

    async def claim(self, key: str, ttl_seconds: int) -> bool:
        now = time.monotonic()
        self._seen = {k: exp for k, exp in self._seen.items() if exp > now}
        if key in self._seen:
            return False
        self._seen[key] = now + ttl_seconds
        return True

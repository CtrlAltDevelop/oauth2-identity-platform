"""OAuth error contract (RFC 6749 §5.2). Messages never reveal internals."""


class OAuthError(Exception):
    error = "invalid_request"
    status = 400

    def __init__(
        self,
        description: str,
        headers: dict[str, str] | None = None,
        reason: str | None = None,
        persist: bool = False,
    ) -> None:
        super().__init__(description)
        self.description = description
        self.headers = headers or {}
        self.reason = reason  # internal, for logs only: never sent to the caller
        self.persist = persist  # commit the DB work done so far (e.g. revocations) despite failing


class InvalidRequest(OAuthError):
    error = "invalid_request"


class InvalidClient(OAuthError):
    error = "invalid_client"
    status = 401


class InvalidGrant(OAuthError):
    error = "invalid_grant"


class UnauthorizedClient(OAuthError):
    error = "unauthorized_client"


class UnsupportedGrantType(OAuthError):
    error = "unsupported_grant_type"


class InvalidScope(OAuthError):
    error = "invalid_scope"


class InvalidTarget(OAuthError):
    error = "invalid_target"


class RateLimited(OAuthError):
    error = "temporarily_unavailable"
    status = 429


class InvalidDpopProof(OAuthError):
    error = "invalid_dpop_proof"


class UseDpopNonce(OAuthError):
    error = "use_dpop_nonce"


class AuthorizationPending(OAuthError):
    error = "authorization_pending"


class SlowDown(OAuthError):
    error = "slow_down"


class ExpiredToken(OAuthError):
    error = "expired_token"


class AccessDenied(OAuthError):
    error = "access_denied"

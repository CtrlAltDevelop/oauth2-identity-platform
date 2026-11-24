"""Authorization endpoint logic (RFC 6749 §4.1, RFC 7636, RFC 8707, RFC 9207, spec §10.1)."""

import json
import re
import secrets
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, cast
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import structlog
from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwk import KeySet, KeySetSerialization

from idp.domain.entities import (
    ACR_MFA,
    GRANT_AUTHORIZATION_CODE,
    Client,
    IssuedCode,
    SsoSession,
)
from idp.domain.errors import InvalidRequest
from idp.infra.db.repos_admin import ClientSessionRepository
from idp.infra.db.repos_auth import (
    AuthRequestRepository,
    CodeRepository,
    ConsentRepository,
    ParRepository,
)
from idp.infra.db.repositories import ClientRepository, ResourceRepository
from idp.services.oidc import OIDC_RESOURCE, OIDC_SCOPES

log = structlog.get_logger()

CHALLENGE_RE = re.compile(r"^[A-Za-z0-9\-_]{43}$")  # base64url(SHA-256) is exactly 43 chars
MIN_STATE_LENGTH = 8
MAX_NONCE_LENGTH = 256
HANDLE_BYTES = 32
CODE_BYTES = 32
FAMILY_BYTES = 16
REQUEST_ALGS = ["ES256", "RS256"]
REQUEST_RESERVED = {"iss", "aud", "exp", "nbf", "iat", "jti", "request", "request_uri"}
MAX_REQUEST_LIFETIME = 3600
MAX_DETAILS = 5
MAX_DETAILS_BYTES = 4096
PAR_PREFIX = "urn:ietf:params:oauth:request_uri:"
PAR_TTL = timedelta(seconds=90)
PROMPTS = {"none", "login", "consent"}


class AuthorizationPageError(Exception):
    """Not safe to redirect (unknown client or redirect_uri): show an error page instead."""


class AuthorizationRedirectError(Exception):
    def __init__(self, error: str, description: str, redirect_uri: str, state: str | None) -> None:
        super().__init__(description)
        self.error, self.description = error, description
        self.redirect_uri, self.state = redirect_uri, state


@dataclass(frozen=True)
class Step:
    kind: Literal["login", "consent", "redirect"]
    url: str | None = None


def build_redirect(redirect_uri: str, params: dict[str, str]) -> str:
    parts = urlsplit(redirect_uri)
    query = parse_qsl(parts.query, keep_blank_values=True) + list(params.items())
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), ""))


@dataclass(frozen=True)
class PendingView:
    client: Client
    scopes: list[str]
    login_email: str | None
    params: dict[str, Any]


class AuthorizeService:
    def __init__(  # noqa: PLR0913 - collaborators are explicit
        self,
        clients: ClientRepository,
        resources: ResourceRepository,
        requests: AuthRequestRepository,
        codes: CodeRepository,
        consents: ConsentRepository,
        client_sessions: ClientSessionRepository,
        pars: ParRepository,
        issuer: str,
        auth_request_ttl: int,
        code_ttl: int,
        rar_types: frozenset[str] = frozenset(),
    ) -> None:
        self._rar_types = rar_types
        self._clients, self._resources = clients, resources
        self._requests, self._codes, self._consents = requests, codes, consents
        self._client_sessions = client_sessions
        self._pars = pars
        self._issuer = issuer
        self._request_ttl = timedelta(seconds=auth_request_ttl)
        self._code_ttl = timedelta(seconds=code_ttl)

    async def begin(self, query: list[tuple[str, str]]) -> str:
        """Validate a /authorize request and park it server-side. Returns the handle."""
        params = _single_valued(query)
        client = await self._clients.get_by_client_id(params.get("client_id", ""))
        if client is None or not client.is_active:
            raise AuthorizationPageError("Unknown or inactive application")
        if "request" in params:
            if "request_uri" in params:
                raise AuthorizationPageError("Use either request or request_uri, not both")
            params = await self._open_request_object(client, params)
        elif client.require_signed_request and "request_uri" not in params:
            raise AuthorizationPageError("This application must send a signed request object")
        if "request_uri" in params:  # RFC 9126: only the pushed parameters count
            stored = await self._pars.consume(
                params["request_uri"], client.client_id, datetime.now(UTC)
            )
            if stored is None:
                raise AuthorizationPageError("This sign-in link is invalid or has expired.")
            params = {**stored, "client_id": client.client_id}
        elif client.require_par:
            raise AuthorizationPageError("This application must use pushed authorization requests")
        redirect_uri = params.get("redirect_uri", "")
        if redirect_uri not in client.redirect_uris:  # exact string match, spec §10.1
            raise AuthorizationPageError("Redirect URI is not registered for this application")
        validated = await self._validate_for_redirect(client, params)
        handle = secrets.token_urlsafe(HANDLE_BYTES)
        await self._requests.create(
            handle, client.client_id, validated, datetime.now(UTC), self._request_ttl
        )
        return handle

    async def _validate_for_redirect(self, client: Client, p: dict[str, str]) -> dict[str, Any]:
        redirect_uri, state = p["redirect_uri"], p.get("state")

        def fail(error: str, description: str) -> AuthorizationRedirectError:
            return AuthorizationRedirectError(error, description, redirect_uri, state)

        if not state or len(state) < MIN_STATE_LENGTH:
            raise fail(
                "invalid_request", f"state of at least {MIN_STATE_LENGTH} characters is required"
            )
        if p.get("response_type") != "code":
            raise fail("unsupported_response_type", "Only response_type=code is supported")
        if GRANT_AUTHORIZATION_CODE not in client.grant_types:
            raise fail("unauthorized_client", "Client may not use the authorization code grant")
        if p.get("code_challenge_method") != "S256":
            raise fail("invalid_request", "code_challenge_method must be S256")
        if not CHALLENGE_RE.match(p.get("code_challenge", "")):
            raise fail("invalid_request", "A valid S256 code_challenge is required")
        prompt = p.get("prompt")
        if prompt is not None and prompt not in PROMPTS:
            raise fail("invalid_request", "Unsupported prompt value")
        max_age = p.get("max_age")
        if max_age is not None and not (max_age.isdigit() and int(max_age) >= 0):
            raise fail("invalid_request", "max_age must be a non-negative integer")
        nonce = p.get("nonce")
        if nonce is not None and len(nonce) > MAX_NONCE_LENGTH:
            raise fail("invalid_request", "nonce is too long")
        details = self._parse_details(p.get("authorization_details"), fail)
        dpop_jkt = p.get("dpop_jkt")
        if dpop_jkt is not None and not CHALLENGE_RE.match(dpop_jkt):  # a SHA-256 thumbprint
            raise fail("invalid_request", "dpop_jkt must be a base64url SHA-256 thumbprint")
        scopes = sorted(set(p.get("scope", "").split()))
        if not scopes or not set(scopes) <= client.allowed_scopes:
            raise fail("invalid_scope", "Requested scope is not allowed for this client")
        api_scopes = set(scopes) - OIDC_SCOPES
        if "openid" not in scopes and set(scopes) & OIDC_SCOPES:
            raise fail("invalid_scope", "profile and email require the openid scope")
        resource_id = p.get("resource") or ("" if api_scopes else OIDC_RESOURCE)
        resource = await self._resources.get_by_identifier(resource_id)
        if resource is None:
            raise fail("invalid_target", "A known resource parameter is required (RFC 8707)")
        if not api_scopes <= resource.scopes:
            raise fail("invalid_scope", "Scopes must all belong to the requested resource")
        wants_mfa = ACR_MFA in p.get("acr_values", "").split() or bool(
            set(scopes) & resource.sensitive_scopes
        )  # an explicit ask, or a sensitive scope: step-up (spec §10.8, §11.5)
        return {
            "require_acr": ACR_MFA if wants_mfa else None,
            "redirect_uri": redirect_uri,
            "state": state,
            "scopes": scopes,
            "resource": resource.identifier,
            "code_challenge": p["code_challenge"],
            "nonce": nonce,
            "dpop_jkt": dpop_jkt,
            "authorization_details": details,
            "prompt": prompt,
            "max_age": int(max_age) if max_age is not None else None,
            "login_done": False,
            "consent_done": False,
        }

    async def _open_request_object(self, client: Client, params: dict[str, str]) -> dict[str, str]:
        """JAR (RFC 9101): the parameters come from a JWT the client signed, not from the URL."""
        if not client.jwks:
            raise AuthorizationPageError("This application has no keys for signed requests")
        try:
            decoded = jwt.decode(
                params["request"],
                KeySet.import_key_set(cast(KeySetSerialization, client.jwks)),
                algorithms=REQUEST_ALGS,
            )
            jwt.JWTClaimsRegistry(
                leeway=30,
                iss={"essential": True, "value": client.client_id},
                aud={"essential": True, "value": self._issuer},
                exp={"essential": True},
            ).validate(decoded.claims)
            if decoded.claims["exp"] - time.time() > MAX_REQUEST_LIFETIME:
                raise ValueError("request object lives too long")
        except (JoseError, ValueError, KeyError, TypeError) as exc:
            raise AuthorizationPageError("The signed request is not valid") from exc
        merged = {"client_id": client.client_id}
        for name, value in decoded.claims.items():
            if name in REQUEST_RESERVED or name == "client_id":
                continue
            merged[name] = value if isinstance(value, str) else json.dumps(value)
        return merged

    async def push(self, client: Client, params: dict[str, str]) -> tuple[str, int]:
        """PAR (RFC 9126): validate now, so mistakes surface at the client, not in a browser."""
        if "request_uri" in params:
            raise InvalidRequest("request_uri must not be pushed")
        if "request" in params:
            try:
                params = await self._open_request_object(client, params)
            except AuthorizationPageError as exc:
                raise InvalidRequest(str(exc)) from None
        elif client.require_signed_request:
            raise InvalidRequest("This client must push a signed request object")
        full = {**params, "client_id": client.client_id}
        if full.get("redirect_uri", "") not in client.redirect_uris:
            raise InvalidRequest("redirect_uri is not registered for this client")
        try:
            await self._validate_for_redirect(client, full)
        except AuthorizationRedirectError as exc:
            rejected = InvalidRequest(exc.description)
            rejected.error = exc.error
            raise rejected from None
        request_uri = PAR_PREFIX + secrets.token_urlsafe(HANDLE_BYTES)
        await self._pars.create(request_uri, client.client_id, full, datetime.now(UTC), PAR_TTL)
        return request_uri, int(PAR_TTL.total_seconds())

    async def next_step(self, handle: str, session: SsoSession | None) -> tuple[Step, Client]:
        pending = await self._requests.get(handle, datetime.now(UTC))
        if pending is None:
            raise AuthorizationPageError(
                "This sign-in request has expired. Start again from the app."
            )
        client = await self._clients.get_by_client_id(pending.client_id)
        if client is None or not client.is_active:  # suspended mid-flow
            await self._requests.delete(handle)
            raise AuthorizationPageError("Unknown or inactive application")
        p = pending.params
        now = datetime.now(UTC)
        if _needs_login(p, session, now):
            self._reject_if_silent(p, "login_required")
            return Step("login"), client
        assert session is not None  # noqa: S101 - _needs_login returned False  # nosec
        if p.get("require_acr") and session.acr != p["require_acr"]:
            # they signed in again and still lack the level: no second factor to give
            raise AuthorizationRedirectError(
                "unmet_authentication_requirements",
                "Two-step verification is required for this request",
                p["redirect_uri"],
                p["state"],
            )
        scopes = frozenset(p["scopes"])
        if await self._needs_consent(client, p, session, scopes):
            self._reject_if_silent(p, "consent_required")
            return Step("consent"), client
        url = await self._issue_code(client, p, session, now)
        await self._requests.delete(handle)
        return Step("redirect", url), client

    def _reject_if_silent(self, p: dict[str, Any], error: str) -> None:
        if p.get("prompt") == "none":
            raise AuthorizationRedirectError(
                error, "Interaction required", p["redirect_uri"], p["state"]
            )

    def _parse_details(self, raw: str | None, fail: Any) -> list[dict[str, Any]] | None:
        """RFC 9396: structured permissions for one transaction, from allowed types only."""
        if raw is None:
            return None
        if not self._rar_types:
            raise fail("invalid_request", "authorization_details is not supported")
        try:
            details = json.loads(raw)
        except ValueError:
            raise fail(
                "invalid_authorization_details", "authorization_details is not JSON"
            ) from None
        valid = (
            isinstance(details, list)
            and 0 < len(details) <= MAX_DETAILS
            and len(raw) <= MAX_DETAILS_BYTES
            and all(isinstance(d, dict) and d.get("type") in self._rar_types for d in details)
        )
        if not valid:
            raise fail("invalid_authorization_details", "Unknown or malformed authorization detail")
        return list(details)

    async def _needs_consent(
        self, client: Client, p: dict[str, Any], session: SsoSession, scopes: frozenset[str]
    ) -> bool:
        if p.get("authorization_details") and not p.get("consent_done"):
            return True  # a per-transaction permission is confirmed every time, first-party too
        if client.first_party:
            return False
        if p.get("prompt") == "consent" and not p.get("consent_done"):
            return True
        granted = await self._consents.granted_scopes(session.user_id, client.id)
        return not scopes <= granted

    async def _issue_code(
        self, client: Client, p: dict[str, Any], session: SsoSession, now: datetime
    ) -> str:
        await self._client_sessions.touch(session.id, client.client_id, now)
        code = secrets.token_urlsafe(CODE_BYTES)
        await self._codes.add(
            code,
            IssuedCode(
                client_id=client.client_id,
                user_id=session.user_id,
                session_id=session.id,
                redirect_uri=p["redirect_uri"],
                scopes=tuple(p["scopes"]),
                resource=p["resource"],
                code_challenge=p["code_challenge"],
                nonce=p.get("nonce"),
                auth_time=session.auth_time,
                expires_at=now + self._code_ttl,
                family_id=secrets.token_urlsafe(FAMILY_BYTES),
                acr=session.acr,
                amr=session.amr,
                dpop_jkt=p.get("dpop_jkt"),
                authorization_details=tuple(p["authorization_details"])
                if p.get("authorization_details")
                else None,
            ),
        )
        return build_redirect(
            p["redirect_uri"], {"code": code, "state": p["state"], "iss": self._issuer}
        )

    async def mark_done(self, handle: str, key: Literal["login_done", "consent_done"]) -> None:
        pending = await self._requests.get(handle, datetime.now(UTC))
        if pending is not None:
            await self._requests.update_params(handle, {**pending.params, key: True})

    async def record_consent(self, handle: str, session: SsoSession, approved: bool) -> None:
        pending = await self._requests.get(handle, datetime.now(UTC))
        if pending is None:
            raise AuthorizationPageError(
                "This sign-in request has expired. Start again from the app."
            )
        p = pending.params
        if not approved:
            await self._requests.delete(handle)
            raise AuthorizationRedirectError(
                "access_denied", "The user denied the request", p["redirect_uri"], p["state"]
            )
        client = await self._clients.get_by_client_id(pending.client_id)
        if client is None or not client.is_active:
            raise AuthorizationPageError("Unknown or inactive application")
        await self._consents.grant(
            session.user_id, client.id, frozenset(p["scopes"]), datetime.now(UTC)
        )
        await self.mark_done(handle, "consent_done")

    async def pending_view(self, handle: str) -> "PendingView | None":
        pending = await self._requests.get(handle, datetime.now(UTC))
        if pending is None:
            return None
        client = await self._clients.get_by_client_id(pending.client_id)
        if client is None or not client.is_active:
            return None
        return PendingView(
            client, list(pending.params["scopes"]), pending.login_email, pending.params
        )

    async def set_login_email(self, handle: str, email: str) -> None:
        await self._requests.set_login_email(handle, email)

    def error_redirect_url(self, exc: AuthorizationRedirectError) -> str:
        params = {"error": exc.error, "error_description": exc.description, "iss": self._issuer}
        if exc.state:
            params["state"] = exc.state
        return build_redirect(exc.redirect_uri, params)


def _single_valued(query: list[tuple[str, str]]) -> dict[str, str]:
    params: dict[str, str] = {}
    for name, value in query:
        if name in params:
            raise AuthorizationPageError("Parameters must not repeat")
        params[name] = value
    return params


def _needs_login(p: dict[str, Any], session: SsoSession | None, now: datetime) -> bool:
    if session is None:
        return True
    if p.get("prompt") == "login" and not p.get("login_done"):
        return True
    if p.get("require_acr") and session.acr != p["require_acr"] and not p.get("login_done"):
        return True  # sign in again, this time through the second factor
    max_age = p.get("max_age")
    return (
        max_age is not None
        and not p.get("login_done")
        and (now - session.auth_time).total_seconds() > max_age
    )

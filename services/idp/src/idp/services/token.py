import secrets
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import structlog

from idp.config import MAX_ACCESS_TOKEN_TTL
from idp.domain.entities import (
    GRANT_AUTHORIZATION_CODE,
    GRANT_CLIENT_CREDENTIALS,
    GRANT_DEVICE_CODE,
    GRANT_REFRESH_TOKEN,
    Client,
    IssuedCode,
    RefreshGrant,
    Resource,
    User,
)
from idp.domain.errors import (
    AccessDenied,
    AuthorizationPending,
    ExpiredToken,
    InvalidGrant,
    InvalidRequest,
    InvalidScope,
    InvalidTarget,
    SlowDown,
    UnauthorizedClient,
)
from idp.infra.db.repos_auth import (
    CodeRepository,
    RefreshTokenRepository,
    SessionRepository,
    UserRepository,
)
from idp.infra.db.repos_flows import DeviceCodeRepository
from idp.infra.db.repositories import ResourceRepository
from idp.infra.denylist import Denylist, sid_key
from idp.infra.metrics import SECURITY_EVENTS
from idp.services.audit import AuditService
from idp.services.keys import KeyService
from idp.services.oidc import id_token_claims
from idp.services.pkce import verifier_matches

log = structlog.get_logger()
JTI_BYTES = 16
FAMILY_BYTES = 16
SLOW_DOWN_STEP = 5
REFRESH_BYTES = 32


@dataclass(frozen=True)
class TokenPolicy:
    issuer: str
    default_ttl: int
    refresh_ttl: int
    refresh_idle: int
    refresh_public_ttl: int


@dataclass(frozen=True)
class TokenResponse:
    access_token: str
    expires_in: int
    scope: str
    refresh_token: str | None = None
    id_token: str | None = None
    token_type: str = "Bearer"  # noqa: S105  # nosec B105 - RFC 6749 token type
    issued_token_type: str | None = None
    authorization_details: tuple[dict[str, Any], ...] | None = None

    def as_json(self) -> dict[str, Any]:
        body: dict[str, Any] = {
            "access_token": self.access_token,
            "token_type": self.token_type,
            "expires_in": self.expires_in,
            "scope": self.scope,
        }
        if self.refresh_token:
            body["refresh_token"] = self.refresh_token
        if self.id_token:
            body["id_token"] = self.id_token
        if self.issued_token_type:
            body["issued_token_type"] = self.issued_token_type
        if self.authorization_details:
            body["authorization_details"] = list(self.authorization_details)
        return body


class TokenService:
    def __init__(  # noqa: PLR0913 - collaborators are explicit
        self,
        resources: ResourceRepository,
        keys: KeyService,
        codes: CodeRepository,
        users: UserRepository,
        refresh: RefreshTokenRepository,
        sessions: SessionRepository,
        denylist: Denylist,
        policy: TokenPolicy,
        audit: AuditService,
        devices: DeviceCodeRepository,
    ) -> None:
        self._resources, self._keys, self._codes, self._users = resources, keys, codes, users
        self._refresh, self._sessions, self._denylist = refresh, sessions, denylist
        self._policy = policy
        self._audit = audit
        self._devices = devices

    async def client_credentials(
        self,
        client: Client,
        scope: str | None,
        resource_id: str | None,
        jkt: str | None = None,
        x5t: str | None = None,
    ) -> TokenResponse:
        if GRANT_CLIENT_CREDENTIALS not in client.grant_types:
            raise UnauthorizedClient("Client may not use this grant type")
        if not resource_id:
            raise InvalidRequest("resource is required")  # RFC 8707, spec §10.2
        resource = await self._resources.get_by_identifier(resource_id)
        if resource is None:
            raise InvalidTarget("Unknown resource")
        granted = _resolve_scopes(client, resource.scopes, scope)
        claims = self._claims(
            resource,
            client,
            sorted(granted),
            sub=client.client_id,
            sub_type="client",
            jkt=jkt,
            x5t=x5t,
        )
        token = await self._keys.sign_access_token(claims)
        _log_issued("client_credentials", client, claims)
        return TokenResponse(
            token, claims["exp"] - claims["iat"], claims["scope"], token_type=_token_type(jkt)
        )

    async def authorization_code(  # noqa: PLR0913
        self,
        client: Client,
        code: str | None,
        redirect_uri: str | None,
        verifier: str | None,
        jkt: str | None = None,
    ) -> TokenResponse:
        if GRANT_AUTHORIZATION_CODE not in client.grant_types:
            raise UnauthorizedClient("Client may not use this grant type")
        if not code or not redirect_uri or not verifier:
            raise InvalidRequest("code, redirect_uri and code_verifier are required")
        now = datetime.now(UTC)
        issued = await self._codes.consume(code, now)  # atomic: only one caller can win
        if issued is None:
            await self._on_code_reuse(client, code, now)
            raise InvalidGrant(
                "Invalid authorization code", reason="unknown_or_consumed", persist=True
            )
        if (
            issued.client_id != client.client_id
            or issued.redirect_uri != redirect_uri
            or issued.expires_at <= now
            or not verifier_matches(verifier, issued.code_challenge)
            or (issued.dpop_jkt is not None and issued.dpop_jkt != jkt)  # code bound to a key
        ):
            raise InvalidGrant("Invalid authorization code", reason="code_binding_mismatch")
        user = await self._users.get_by_id(issued.user_id)
        resource = await self._resources.get_by_identifier(issued.resource)
        if user is None or not user.is_active or resource is None:
            raise InvalidGrant("Invalid authorization code", reason="subject_unavailable")
        if user.tenant_id != client.tenant_id:
            raise InvalidGrant("Invalid authorization code", reason="tenant_mismatch")
        grant = self._new_grant(client, issued, resource, now, jkt)
        return await self._issue_user_tokens(
            client, grant, resource, (None, now), (user, issued.nonce)
        )

    async def device_code(
        self, client: Client, device_code: str | None, jkt: str | None
    ) -> TokenResponse:
        """RFC 8628 §3.4-3.5: poll until the user decides; one winner redeems the code."""
        if GRANT_DEVICE_CODE not in client.grant_types:
            raise UnauthorizedClient("Client may not use this grant type")
        if not device_code:
            raise InvalidRequest("device_code is required")
        now = datetime.now(UTC)
        auth = await self._devices.by_device_code(device_code)
        if auth is None or auth.client_id != client.client_id:
            raise InvalidGrant("Invalid device code", reason="unknown_or_foreign")
        if auth.expires_at <= now or auth.consumed_at is not None:
            raise ExpiredToken("The device code has expired")
        interval = auth.interval
        if auth.last_polled_at and (now - auth.last_polled_at).total_seconds() < interval:
            interval += SLOW_DOWN_STEP  # RFC 8628 §3.5: back off for good
            await self._devices.touch_poll(device_code, now, interval)
            raise SlowDown("Polling too fast", persist=True)
        await self._devices.touch_poll(device_code, now, interval)
        if auth.status == "denied":
            raise AccessDenied("The user denied the request", persist=True)
        if auth.status != "approved" or auth.user_id is None or auth.session_id is None:
            raise AuthorizationPending("Waiting for the user", persist=True)
        if not await self._devices.consume(device_code, now):
            raise InvalidGrant("Invalid device code", reason="already_redeemed")
        user = await self._users.get_by_id(auth.user_id)
        resource = await self._resources.get_by_identifier(auth.resource)
        if user is None or not user.is_active or resource is None:
            raise InvalidGrant("Invalid device code", reason="subject_unavailable")
        if user.tenant_id != client.tenant_id:
            raise InvalidGrant("Invalid device code", reason="tenant_mismatch")
        issued = IssuedCode(
            client_id=client.client_id,
            user_id=auth.user_id,
            session_id=auth.session_id,
            redirect_uri="",
            scopes=auth.scopes,
            resource=auth.resource,
            code_challenge="",
            nonce=None,
            auth_time=auth.auth_time or now,
            expires_at=now,
            family_id=secrets.token_urlsafe(FAMILY_BYTES),
            acr=auth.acr,
            amr=auth.amr,
        )
        grant = self._new_grant(client, issued, resource, now, jkt)
        return await self._issue_user_tokens(client, grant, resource, (None, now), (user, None))

    async def refresh_token(
        self, client: Client, token: str | None, scope: str | None, jkt: str | None = None
    ) -> TokenResponse:
        """Rotate: every use returns a new token; reusing a spent one revokes the family."""
        if GRANT_REFRESH_TOKEN not in client.grant_types:
            raise UnauthorizedClient("Client may not use this grant type")
        if not token:
            raise InvalidRequest("refresh_token is required")
        now = datetime.now(UTC)
        grant = await self._refresh.find(token)
        if grant is None or grant.client_id != client.client_id:
            raise InvalidGrant("Invalid refresh token", reason="unknown_or_foreign")
        if grant.dpop_jkt is not None and grant.dpop_jkt != jkt:
            # a key-bound token without its key: refuse without spending the real owner's token
            raise InvalidGrant("Invalid refresh token", reason="dpop_key_mismatch")
        if grant.used_at is not None:
            await self._on_refresh_reuse(client, grant, now)
            raise InvalidGrant("Invalid refresh token", reason="reuse_detected", persist=True)
        if grant.revoked_at is not None or now >= min(grant.expires_at, grant.idle_expires_at):
            raise InvalidGrant("Invalid refresh token", reason="revoked_or_expired")
        if not await self._refresh.mark_used(token, now):  # lost a concurrent rotation race
            await self._on_refresh_reuse(client, grant, now)
            raise InvalidGrant("Invalid refresh token", reason="reuse_detected", persist=True)
        user = await self._users.get_by_id(grant.user_id)
        resource = await self._resources.get_by_identifier(grant.resource)
        if user is None or not user.is_active or resource is None:
            raise InvalidGrant("Invalid refresh token", reason="subject_unavailable")
        if user.tenant_id != client.tenant_id:
            raise InvalidGrant("Invalid refresh token", reason="tenant_mismatch")
        if not await self._sessions.is_live(grant.session_id, now):
            await self._refresh.revoke_family(grant.family_id, now)
            raise InvalidGrant("Invalid refresh token", reason="session_ended", persist=True)
        narrowed = _narrow(grant.scopes, scope)
        next_grant = RefreshGrant(
            id=uuid4(),
            family_id=grant.family_id,
            user_id=grant.user_id,
            client_id=grant.client_id,
            session_id=grant.session_id,
            scopes=narrowed,
            resource=grant.resource,
            auth_time=grant.auth_time,
            expires_at=grant.expires_at,  # the absolute lifetime never extends
            idle_expires_at=min(
                grant.expires_at, now + timedelta(seconds=self._policy.refresh_idle)
            ),
            used_at=None,
            revoked_at=None,
            acr=grant.acr,
            amr=grant.amr,
            dpop_jkt=grant.dpop_jkt or jkt,
            authorization_details=grant.authorization_details,
        )
        return await self._issue_user_tokens(
            client, next_grant, resource, (grant.id, now), (user, None)
        )

    def _new_grant(  # type: ignore[no-untyped-def]  # noqa: PLR0913
        self, client: Client, issued, resource: Resource, now: datetime, jkt: str | None
    ) -> RefreshGrant:
        lifetime = self._policy.refresh_public_ttl if client.is_public else self._policy.refresh_ttl
        return RefreshGrant(
            id=uuid4(),
            family_id=issued.family_id or secrets.token_urlsafe(16),
            user_id=issued.user_id,
            client_id=client.client_id,
            session_id=issued.session_id,
            scopes=issued.scopes,
            resource=resource.identifier,
            auth_time=issued.auth_time,
            expires_at=now + timedelta(seconds=lifetime),
            idle_expires_at=now + timedelta(seconds=min(lifetime, self._policy.refresh_idle)),
            used_at=None,
            revoked_at=None,
            acr=issued.acr,
            amr=issued.amr,
            dpop_jkt=jkt,
            authorization_details=issued.authorization_details,
        )

    async def _issue_user_tokens(
        self,
        client: Client,
        grant: RefreshGrant,
        resource: Resource,
        lineage: tuple[UUID | None, datetime],
        subject: tuple[User, str | None],
    ) -> TokenResponse:
        parent_id, now = lineage
        user, nonce = subject
        claims = self._claims(
            resource,
            client,
            list(grant.scopes),
            sub=str(grant.user_id),
            sub_type="user",
            tenant=user.tenant_id,
            sid=grant.session_id,
            auth_time=int(grant.auth_time.timestamp()),
            acr=grant.acr,
            amr=list(grant.amr),
            jkt=grant.dpop_jkt,
            **(
                {"authorization_details": list(grant.authorization_details)}
                if grant.authorization_details
                else {}
            ),
        )
        access = await self._keys.sign_access_token(claims)
        id_token = None
        if "openid" in grant.scopes:
            id_claims = id_token_claims(
                self._policy.issuer, client.client_id, user, grant, access, nonce
            )
            id_token = await self._keys.sign_id_token(id_claims)
        refresh = None
        if GRANT_REFRESH_TOKEN in client.grant_types:
            refresh = secrets.token_urlsafe(REFRESH_BYTES)
            await self._refresh.add(refresh, grant, parent_id, now)
        _log_issued("refresh_token" if parent_id else "authorization_code", client, claims)
        return TokenResponse(
            access,
            claims["exp"] - claims["iat"],
            claims["scope"],
            refresh,
            id_token,
            _token_type(grant.dpop_jkt),
            authorization_details=grant.authorization_details,
        )

    def _claims(  # noqa: PLR0913
        self,
        resource: Resource,
        client: Client,
        scopes: list[str],
        sub: str,
        sub_type: str,
        **extra: object,
    ) -> dict[str, Any]:
        ttl = min(resource.access_token_ttl or self._policy.default_ttl, MAX_ACCESS_TOKEN_TTL)
        iat = int(time.time())
        tenant = str(extra.pop("tenant", client.tenant_id))
        jkt = str(extra.pop("jkt", "") or "")
        x5t = str(extra.pop("x5t", "") or "")
        claims: dict[str, Any] = {
            "iss": self._policy.issuer,
            "sub": sub,
            "sub_type": sub_type,
            "aud": resource.identifier,
            "client_id": client.client_id,
            "scope": " ".join(scopes),
            "iat": iat,
            "nbf": iat,
            "exp": iat + ttl,
            "jti": secrets.token_urlsafe(JTI_BYTES),
            "tenant": tenant,
            **extra,
        }
        cnf: dict[str, str] = {}
        if jkt:
            cnf["jkt"] = jkt  # RFC 9449 §6: the access token is bound to this key
        if x5t:
            cnf["x5t#S256"] = x5t  # RFC 8705 §3.1: bound to this client certificate
        if cnf:
            claims["cnf"] = cnf
        return claims

    async def _on_code_reuse(self, client: Client, code: str, now: datetime) -> None:
        family = await self._codes.consumed_family(code)
        if family is None:
            return
        await self._refresh.revoke_family(family, now)  # tokens minted from it die (spec §8.4)
        log.warning("oauth.code_reuse", client_id=client.client_id, family=family)

    async def _on_refresh_reuse(self, client: Client, grant: RefreshGrant, now: datetime) -> None:
        """Theft signal (spec §8.3): kill the family and the session it belongs to."""
        SECURITY_EVENTS.labels("refresh_reuse").inc()
        await self._refresh.revoke_family(grant.family_id, now)
        await self._refresh.revoke_for_session(grant.session_id, now)
        await self._sessions.revoke(grant.session_id, now)
        await self._denylist.deny(sid_key(grant.session_id), MAX_ACCESS_TOKEN_TTL)
        log.warning(
            "oauth.refresh_reuse",
            client_id=client.client_id,
            family=grant.family_id,
            sid=grant.session_id,
        )
        await self._audit.record(
            "refresh.reuse_detected",
            ("client", client.client_id),
            "denied",
            target=("user", str(grant.user_id)),
            client_id=client.client_id,
            session_id=grant.session_id,
            details={"family": grant.family_id},
        )


def _token_type(jkt: str | None) -> str:
    return "DPoP" if jkt else "Bearer"  # noqa: S105  # nosec B105 - RFC 9449 token type


def _log_issued(grant: str, client: Client, claims: dict[str, object]) -> None:
    log.info(
        "token.issued",
        grant=grant,
        client_id=client.client_id,
        sub=claims["sub"],
        aud=claims["aud"],
        scope=claims["scope"],
        jti=claims["jti"],
    )


def _narrow(original: tuple[str, ...], requested: str | None) -> tuple[str, ...]:
    if requested is None or not requested.strip():
        return original
    wanted = set(requested.split())
    if not wanted <= set(original):  # RFC 6749 §6: a refresh may never widen the grant
        raise InvalidScope("Requested scope exceeds the original grant")
    return tuple(sorted(wanted))


def _resolve_scopes(
    client: Client, resource_scopes: frozenset[str], requested: str | None
) -> set[str]:
    available = client.allowed_scopes & resource_scopes
    if requested is None or not requested.strip():
        granted = set(available)
    else:
        granted = set(requested.split())
        if not granted <= available:
            raise InvalidScope("Requested scope is not allowed for this client and resource")
    if not granted:
        raise InvalidScope("No scope is available for this client and resource")
    return granted

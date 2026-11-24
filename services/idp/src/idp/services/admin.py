"""Admin operations on clients, resources and scopes (spec §28, §31 stage A)."""

import ipaddress
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

import structlog
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from idp.domain.entities import (
    AUTH_BASIC,
    AUTH_NONE,
    AUTH_PRIVATE_KEY_JWT,
    AUTH_TLS,
    GRANT_AUTHORIZATION_CODE,
    GRANT_CLIENT_CREDENTIALS,
    GRANT_DEVICE_CODE,
    GRANT_REFRESH_TOKEN,
    GRANT_TOKEN_EXCHANGE,
)
from idp.infra.crypto.hashing import hash_secret_async
from idp.infra.db import models
from idp.services.audit import AuditService

log = structlog.get_logger()
ALLOWED_GRANTS = {
    GRANT_AUTHORIZATION_CODE,
    GRANT_CLIENT_CREDENTIALS,
    GRANT_REFRESH_TOKEN,
    GRANT_TOKEN_EXCHANGE,
    GRANT_DEVICE_CODE,
}
ALLOWED_AUTH_METHODS = {AUTH_BASIC, AUTH_PRIVATE_KEY_JWT, AUTH_NONE, AUTH_TLS}
LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "[::1]"}
SECRET_PREFIX = "idp_cs_"  # noqa: S105 - lets secret scanners spot leaked client secrets (§29.2)  # nosec
SECRET_BYTES = 32
MAX_REDIRECT_URIS = 10
NEXT_STATUS = {
    "approve": ("pending", "active"),
    "suspend": ("active", "suspended"),
    "resume": ("suspended", "active"),
    "restore": ("deleting", "suspended"),  # undo a delete inside the grace period (§28.4)
}
DELETABLE = ("pending", "active", "suspended")
EDITABLE_FIELDS = frozenset(
    {
        "name", "logo_uri", "homepage_uri", "tos_uri", "policy_uri", "initiate_login_uri",
        "redirect_uris", "post_logout_redirect_uris", "backchannel_logout_uri",
        "require_dpop", "require_par",
    }
)  # fmt: skip
SECRET_GRACE = timedelta(hours=24)  # an old secret keeps working this long after rotation (§28.3)


class AdminError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status, self.message = status, message


def validate_redirect_uri(uri: str) -> str:
    parts = urlsplit(uri)
    host = parts.hostname or ""
    secure = parts.scheme == "https" or (parts.scheme == "http" and host in LOOPBACK_HOSTS)
    if not secure or not host:
        raise AdminError(422, f"redirect_uri must be https (or http on loopback): {uri}")
    if parts.fragment or parts.username or parts.password or "*" in uri:
        raise AdminError(422, "redirect_uri must not contain a fragment, userinfo or wildcard")
    return uri


def _reject_internal_host(uri: str) -> None:
    """A literal private/link-local address is never a logout endpoint (SSRF, spec §29)."""
    host = urlsplit(uri).hostname or ""
    if host in LOOPBACK_HOSTS:
        return  # dev only: validate_redirect_uri already limits http to loopback
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return
    if addr.is_private or addr.is_link_local or addr.is_loopback or addr.is_reserved:
        raise AdminError(422, "backchannel_logout_uri must not point at an internal address")


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _looks_like_uuid(value: str) -> bool:
    try:
        uuid.UUID(value)
    except ValueError:
        return False
    return True


@dataclass(frozen=True)
class NewClient:
    name: str
    client_type: str
    token_endpoint_auth_method: str
    grant_types: list[str]
    redirect_uris: list[str]
    scopes: list[str]
    client_id: str | None = None
    jwks: dict[str, Any] | None = None
    first_party: bool = False
    logo_uri: str | None = None
    homepage_uri: str | None = None
    tos_uri: str | None = None
    policy_uri: str | None = None
    initiate_login_uri: str | None = None
    post_logout_redirect_uris: list[str] | None = None
    backchannel_logout_uri: str | None = None
    require_dpop: bool = False
    require_par: bool = False
    mtls_thumbprints: list[str] | None = None
    tenant_id: str = "default"
    require_signed_request: bool = False
    security_profile: str | None = None


class AdminService:
    def __init__(self, session: AsyncSession, actor: str, audit: AuditService | None = None):
        self._db = session
        self._actor = actor
        self._audit = audit

    async def _note(self, action: str, target: str, diff: dict[str, Any] | None = None) -> None:
        log.info("admin.action", actor=self._actor, action=action, target=target)
        if self._audit is not None:
            details = {"via": "admin", **({"diff": diff} if diff else {})}
            await self._audit.record(
                action, ("admin", self._actor), target=("client", target), details=details
            )

    async def create_client(self, new: NewClient) -> tuple[models.Client, str | None]:
        await self._validate_new_client(new)
        client_id = new.client_id or f"app_{secrets.token_urlsafe(12)}"
        if _looks_like_uuid(client_id):  # must never alias a user id (orders-api owner keys)
            raise AdminError(422, "client_id must not look like a UUID")
        public = new.client_type == "public"
        client = models.Client(
            client_id=client_id,
            name=new.name,
            client_type=new.client_type,
            token_endpoint_auth_method=new.token_endpoint_auth_method,
            grant_types=new.grant_types,
            jwks=new.jwks,
            require_pkce=True,
            first_party=new.first_party,
            status="pending",
            logo_uri=new.logo_uri,
            homepage_uri=new.homepage_uri,
            tos_uri=new.tos_uri,
            policy_uri=new.policy_uri,
            initiate_login_uri=new.initiate_login_uri,
            post_logout_redirect_uris=list(new.post_logout_redirect_uris or []),
            backchannel_logout_uri=new.backchannel_logout_uri,
            require_dpop=new.require_dpop,
            require_par=new.require_par,
            mtls_thumbprints=list(new.mtls_thumbprints or []),
            tenant_id=new.tenant_id,
            require_signed_request=new.require_signed_request,
            security_profile=new.security_profile,
        )
        try:
            async with self._db.begin_nested():
                self._db.add(client)
                await self._db.flush()
        except IntegrityError as exc:
            raise AdminError(409, "client_id already exists") from exc
        for uri in dict.fromkeys(new.redirect_uris):
            self._db.add(models.ClientRedirectUri(client_pk=client.id, uri=uri))
        await self._link_scopes(client, new.scopes)
        secret = None
        if not public and new.token_endpoint_auth_method == AUTH_BASIC:
            secret = SECRET_PREFIX + secrets.token_urlsafe(SECRET_BYTES)
            self._db.add(
                models.ClientSecret(
                    client_pk=client.id, secret_hash=await hash_secret_async(secret)
                )
            )
        await self._db.flush()
        await self._note("client.created", client_id)
        return client, secret

    async def _validate_new_client(self, new: NewClient) -> None:
        public = new.client_type == "public"
        if new.client_type not in ("public", "confidential"):
            raise AdminError(422, "client_type must be public or confidential")
        if new.token_endpoint_auth_method not in ALLOWED_AUTH_METHODS:
            raise AdminError(422, "unsupported token_endpoint_auth_method")
        if public != (new.token_endpoint_auth_method == AUTH_NONE):
            raise AdminError(422, "public clients use auth method none, and only they do")
        if not new.grant_types or not set(new.grant_types) <= ALLOWED_GRANTS:
            raise AdminError(
                422, f"grant_types must be a non-empty subset of {sorted(ALLOWED_GRANTS)}"
            )
        if public and not set(new.grant_types) <= {GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN}:
            raise AdminError(
                422, "public clients may only use authorization_code and refresh_token"
            )
        interactive = {GRANT_AUTHORIZATION_CODE, GRANT_DEVICE_CODE}
        if GRANT_REFRESH_TOKEN in new.grant_types and not interactive & set(new.grant_types):
            raise AdminError(422, "refresh_token needs a user grant (authorization_code, device)")
        if GRANT_AUTHORIZATION_CODE in new.grant_types:
            if not new.redirect_uris or len(new.redirect_uris) > MAX_REDIRECT_URIS:
                raise AdminError(422, "1 to 10 redirect_uris are required for authorization_code")
            for uri in new.redirect_uris:
                validate_redirect_uri(uri)
        if new.security_profile is not None:
            self._validate_profile(new)
        if new.token_endpoint_auth_method == AUTH_TLS and not new.mtls_thumbprints:
            raise AdminError(422, "tls_client_auth clients must register certificate thumbprints")
        if new.token_endpoint_auth_method == AUTH_PRIVATE_KEY_JWT and not (
            new.jwks and new.jwks.get("keys")
        ):
            raise AdminError(422, "private_key_jwt clients must register a jwks")
        for uri in [*(new.post_logout_redirect_uris or []), new.backchannel_logout_uri or ""]:
            if uri:
                validate_redirect_uri(uri)  # https, or http on loopback; no wildcards
        if new.initiate_login_uri:
            validate_redirect_uri(new.initiate_login_uri)
        if new.backchannel_logout_uri:
            _reject_internal_host(new.backchannel_logout_uri)

    @staticmethod
    def _validate_profile(new: NewClient) -> None:
        """A FAPI 2.0 style class (subset): confidential, strong auth, PAR, signed requests, and
        sender-constrained tokens. It rejects weaker configurations; it is not a certification."""
        if new.security_profile != "fapi2":
            raise AdminError(422, "unknown security_profile (supported: fapi2)")
        strong = new.token_endpoint_auth_method in (AUTH_PRIVATE_KEY_JWT, AUTH_TLS)
        if new.client_type != "confidential" or not strong:
            raise AdminError(422, "fapi2 needs a confidential client using private_key_jwt or mTLS")
        if not (new.require_par and new.require_signed_request):
            raise AdminError(422, "fapi2 requires require_par and require_signed_request")
        if not (new.require_dpop or new.token_endpoint_auth_method == AUTH_TLS):
            raise AdminError(422, "fapi2 requires DPoP or certificate-bound tokens")
        if GRANT_CLIENT_CREDENTIALS in new.grant_types and len(new.grant_types) > 1:
            raise AdminError(422, "fapi2 clients do not mix client_credentials with user grants")

    async def _link_scopes(self, client: models.Client, names: list[str]) -> None:
        if any(n.startswith("idp:admin:") for n in names):
            # admin scopes are handed out by the seed/bootstrap only: otherwise one admin could
            # mint a second "person" and satisfy the two-person rule alone (spec §11.3, §29.1)
            raise AdminError(422, "admin scopes cannot be assigned through the API")
        rows = (
            (await self._db.execute(select(models.Scope).where(models.Scope.name.in_(names))))
            .scalars()
            .all()
        )
        if {r.name for r in rows} != set(names):
            raise AdminError(422, "unknown scope in scopes")
        for scope in rows:
            self._db.add(models.ClientScope(client_pk=client.id, scope_id=scope.id))

    async def get_client(self, client_id: str) -> models.Client:
        stmt = (
            select(models.Client)
            .where(models.Client.client_id == client_id)
            .options(
                selectinload(models.Client.redirect_uris),
                selectinload(models.Client.scopes).selectinload(models.ClientScope.scope),
            )
        )
        client = (await self._db.execute(stmt)).scalar_one_or_none()
        if client is None:
            raise AdminError(404, "client not found")
        return client

    async def list_clients(
        self, status: str | None, limit: int, offset: int, tenant_id: str | None = None
    ) -> list[models.Client]:
        stmt = select(models.Client).order_by(models.Client.created_at, models.Client.client_id)
        if status:
            stmt = stmt.where(models.Client.status == status)
        if tenant_id:
            stmt = stmt.where(models.Client.tenant_id == tenant_id)
        stmt = stmt.options(
            selectinload(models.Client.redirect_uris),
            selectinload(models.Client.scopes).selectinload(models.ClientScope.scope),
        )
        return list((await self._db.execute(stmt.limit(limit).offset(offset))).scalars())

    async def transition(self, client_id: str, action: str) -> models.Client:
        client = await self.get_client(client_id)
        expected, target = NEXT_STATUS[action]
        if client.status != expected:
            raise AdminError(409, f"cannot {action} a client in status {client.status}")
        client.status = target
        await self._note(f"client.{action}", client_id)
        return client

    async def update_client(self, client_id: str, changes: dict[str, Any]) -> models.Client:
        """Change the editable fields; the audit row carries the before/after of each one."""
        client = await self.get_client(client_id)
        if client.status in ("deleting", "deleted"):
            raise AdminError(409, f"cannot edit a client in status {client.status}")
        diff: dict[str, Any] = {}
        for field, value in changes.items():
            if field not in EDITABLE_FIELDS:
                raise AdminError(422, f"{field} cannot be changed")
            before = self._current(client, field)
            if before == value:
                continue
            self._apply(client, field, value)
            diff[field] = {"before": before, "after": value}
        if diff:
            client.updated_at = datetime.now(UTC)
            await self._db.flush()
            await self._note("client.updated", client_id, diff)
        return client

    @staticmethod
    def _current(client: models.Client, field: str) -> Any:
        if field == "redirect_uris":
            return sorted(r.uri for r in client.redirect_uris)
        return getattr(client, field)

    def _apply(self, client: models.Client, field: str, value: Any) -> None:
        if field == "redirect_uris":
            if not value or len(value) > MAX_REDIRECT_URIS:
                raise AdminError(422, "1 to 10 redirect_uris are required")
            for uri in value:
                validate_redirect_uri(uri)
            client.redirect_uris[:] = [
                models.ClientRedirectUri(client_pk=client.id, uri=u) for u in dict.fromkeys(value)
            ]
            return
        if field in ("post_logout_redirect_uris",):
            for uri in value:
                validate_redirect_uri(uri)
        if field == "backchannel_logout_uri" and value:
            validate_redirect_uri(value)
            _reject_internal_host(value)
        if field == "initiate_login_uri" and value:
            validate_redirect_uri(value)
        setattr(client, field, value)

    async def rotate_secret(self, client_id: str) -> str:
        """New secret now; the previous one expires after a grace period so deploys can catch up."""
        client = await self.get_client(client_id)
        if client.token_endpoint_auth_method != AUTH_BASIC:
            raise AdminError(422, "only client_secret_basic clients have a secret to rotate")
        now = datetime.now(UTC)
        live = (
            (
                await self._db.execute(
                    select(models.ClientSecret).where(
                        models.ClientSecret.client_pk == client.id,
                        models.ClientSecret.revoked_at.is_(None),
                    )
                )
            )
            .scalars()
            .all()
        )
        rotating = [s for s in live if s.expires_at is not None]
        if rotating and any(_aware(s.expires_at) > now for s in rotating):  # type: ignore[arg-type]
            raise AdminError(409, "a rotation is already in progress")
        for old in live:
            old.expires_at = now + SECRET_GRACE
        secret = SECRET_PREFIX + secrets.token_urlsafe(SECRET_BYTES)
        self._db.add(
            models.ClientSecret(client_pk=client.id, secret_hash=await hash_secret_async(secret))
        )
        await self._db.flush()
        await self._note("client.secret_rotated", client_id)
        return secret

    async def blast_radius(self, client_id: str) -> dict[str, int]:
        """What a delete would cut off: shown before the confirm (dry run, §28.4)."""
        now = datetime.now(UTC)
        refresh = await self._db.execute(
            select(func.count())
            .select_from(models.RefreshToken)
            .where(
                models.RefreshToken.client_id == client_id,
                models.RefreshToken.revoked_at.is_(None),
                models.RefreshToken.used_at.is_(None),
                models.RefreshToken.expires_at > now,
            )
        )
        sessions = await self._db.execute(
            select(func.count())
            .select_from(models.ClientSession)
            .where(
                models.ClientSession.client_id == client_id,
                models.ClientSession.revoked_at.is_(None),
            )
        )
        return {"refresh_tokens": int(refresh.scalar_one()), "sessions": int(sessions.scalar_one())}

    async def start_delete(self, client_id: str) -> models.Client:
        """Phase one: stop everything now, keep the rows so it can be undone for a while."""
        client = await self.get_client(client_id)
        if client.status not in DELETABLE:
            raise AdminError(409, f"cannot delete a client in status {client.status}")
        now = datetime.now(UTC)
        client.status = "deleting"
        await self._db.execute(
            update(models.RefreshToken)
            .where(
                models.RefreshToken.client_id == client_id, models.RefreshToken.revoked_at.is_(None)
            )
            .values(revoked_at=now)
        )
        await self._db.execute(
            update(models.ClientSession)
            .where(
                models.ClientSession.client_id == client_id,
                models.ClientSession.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )
        await self._note("client.delete_started", client_id)
        return client

    async def create_resource(self, identifier: str, name: str, ttl: int | None) -> models.Resource:
        resource = models.Resource(identifier=identifier, name=name, access_token_ttl=ttl)
        try:
            async with self._db.begin_nested():
                self._db.add(resource)
                await self._db.flush()
        except IntegrityError as exc:
            raise AdminError(409, "resource already exists") from exc
        await self._note("resource.created", identifier)
        return resource

    async def list_resources(self) -> list[models.Resource]:
        stmt = select(models.Resource).order_by(models.Resource.identifier)
        return list((await self._db.execute(stmt)).scalars())

    async def create_scope(
        self, name: str, resource: str, description: str, requires_consent: bool, is_sensitive: bool
    ) -> models.Scope:
        row = (
            await self._db.execute(
                select(models.Resource).where(models.Resource.identifier == resource)
            )
        ).scalar_one_or_none()
        if row is None:
            raise AdminError(404, "resource not found")
        if not name.startswith(f"{resource.removesuffix('-api')}:"):
            raise AdminError(422, "scope names follow <resource>:<action>")
        scope = models.Scope(
            name=name,
            resource_id=row.id,
            description=description,
            requires_consent=requires_consent,
            is_sensitive=is_sensitive,
        )
        try:
            async with self._db.begin_nested():
                self._db.add(scope)
                await self._db.flush()
        except IntegrityError as exc:
            raise AdminError(409, "scope already exists") from exc
        await self._note("scope.created", name)
        return scope

    async def list_scopes(self) -> list[tuple[str, str]]:
        stmt = (
            select(models.Scope.name, models.Resource.identifier)
            .join(models.Resource)
            .order_by(models.Scope.name)
        )
        return [(name, resource) for name, resource in (await self._db.execute(stmt)).all()]

from datetime import UTC, datetime
from typing import overload

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from idp.domain.entities import Client, ClientSecret, Resource
from idp.infra.crypto.keystore import SigningKey
from idp.infra.db import models

KEY_STATUS_ACTIVE = "active"
JWKS_PUBLISHED_STATUSES = ("active", "next", "retired")


class ClientRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_by_client_id(self, client_id: str) -> Client | None:
        stmt = (
            select(models.Client)
            .where(models.Client.client_id == client_id)
            .options(
                selectinload(models.Client.secrets),
                selectinload(models.Client.redirect_uris),
                selectinload(models.Client.scopes).selectinload(models.ClientScope.scope),
            )
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        if row is None:
            return None
        return Client(
            id=row.id,
            client_id=row.client_id,
            name=row.name,
            client_type=row.client_type,
            auth_method=row.token_endpoint_auth_method,
            status=row.status,
            grant_types=frozenset(row.grant_types),
            allowed_scopes=frozenset(link.scope.name for link in row.scopes),
            secrets=tuple(
                ClientSecret(s.secret_hash, aware(s.expires_at), aware(s.revoked_at))
                for s in row.secrets
            ),
            jwks=row.jwks,
            redirect_uris=frozenset(r.uri for r in row.redirect_uris),
            first_party=row.first_party,
            logo_uri=row.logo_uri,
            homepage_uri=row.homepage_uri,
            tos_uri=row.tos_uri,
            policy_uri=row.policy_uri,
            brand_color=row.brand_color,
            initiate_login_uri=row.initiate_login_uri,
            post_logout_redirect_uris=frozenset(row.post_logout_redirect_uris or []),
            backchannel_logout_uri=row.backchannel_logout_uri,
            require_dpop=row.require_dpop,
            require_par=row.require_par,
            serves=frozenset(row.audiences_served or []),
            mtls_thumbprints=frozenset(row.mtls_thumbprints or []),
            tenant_id=row.tenant_id,
            require_signed_request=row.require_signed_request,
            security_profile=row.security_profile,
        )


class ResourceRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_by_identifier(self, identifier: str) -> Resource | None:
        stmt = (
            select(models.Resource)
            .where(models.Resource.identifier == identifier)
            .options(selectinload(models.Resource.scopes))
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        if row is None:
            return None
        return Resource(
            identifier=row.identifier,
            access_token_ttl=row.access_token_ttl,
            scopes=frozenset(s.name for s in row.scopes),
            sensitive_scopes=frozenset(s.name for s in row.scopes if s.is_sensitive),
        )


class KeyRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_active(self) -> SigningKey | None:
        stmt = (
            select(models.SigningKeyRow)
            .where(models.SigningKeyRow.status == KEY_STATUS_ACTIVE)
            .order_by(models.SigningKeyRow.not_before.desc())
            .limit(1)
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        return None if row is None else _to_key(row)

    async def list_public_jwks(self) -> list[dict[str, object]]:
        stmt = select(models.SigningKeyRow).where(
            models.SigningKeyRow.status.in_(JWKS_PUBLISHED_STATUSES)
        )
        rows = (await self._session.execute(stmt)).scalars().all()
        return [dict(row.public_jwk) for row in rows]

    async def list_all(self) -> list[models.SigningKeyRow]:
        stmt = select(models.SigningKeyRow).order_by(models.SigningKeyRow.not_before.desc())
        return list((await self._session.execute(stmt)).scalars())

    async def set_status(self, kid: str, status: str, now: datetime) -> bool:
        row = await self._session.get(models.SigningKeyRow, kid)
        if row is None:
            return False
        row.status = status
        if status in ("retired", "revoked"):
            row.not_after = now
        await self._session.flush()
        return True

    async def add(self, key: SigningKey, status: str = KEY_STATUS_ACTIVE) -> None:
        self._session.add(
            models.SigningKeyRow(
                kid=key.kid,
                alg=key.alg,
                public_jwk=key.public_jwk,
                private_key_enc=key.private_key_enc,
                status=status,
            )
        )
        await self._session.flush()


def _to_key(row: models.SigningKeyRow) -> SigningKey:
    return SigningKey(
        kid=row.kid, alg=row.alg, public_jwk=row.public_jwk, private_key_enc=row.private_key_enc
    )


@overload
def aware(value: datetime) -> datetime: ...
@overload
def aware(value: None) -> None: ...
def aware(value: datetime | None) -> datetime | None:
    """SQLite returns naive datetimes; treat them as UTC."""
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value

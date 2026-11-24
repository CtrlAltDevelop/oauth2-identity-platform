"""Repositories for users, SSO sessions, pending authorization requests, codes and consents."""

import uuid
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from idp.domain.entities import (
    ACR_PWD,
    GrantedApp,
    IssuedCode,
    PendingAuthorization,
    RefreshGrant,
    SessionInfo,
    SsoSession,
    User,
)
from idp.infra.crypto.hashing import sha256_hex
from idp.infra.db import models
from idp.infra.db.repositories import aware


class UserRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_by_email(self, email: str) -> User | None:
        row = (
            await self._session.execute(select(models.User).where(models.User.email == email))
        ).scalar_one_or_none()
        return None if row is None else _user(row)

    async def get_by_id(self, user_id: uuid.UUID) -> User | None:
        row = await self._session.get(models.User, user_id)
        return None if row is None else _user(row)

    async def create(
        self, email: str, display_name: str, password_hash: str | None, tenant_id: str = "default"
    ) -> User | None:
        """Returns None when the email is already registered."""
        row = models.User(
            email=email,
            display_name=display_name,
            password_hash=password_hash,
            tenant_id=tenant_id,
        )
        try:
            async with self._session.begin_nested():
                self._session.add(row)
                await self._session.flush()
        except IntegrityError:
            return None
        return _user(row)

    async def record_failure(
        self, user_id: uuid.UUID, count: int, locked_until: datetime | None
    ) -> None:
        await self._session.execute(
            update(models.User)
            .where(models.User.id == user_id)
            .values(failed_login_count=count, locked_until=locked_until)
        )

    async def record_success(self, user_id: uuid.UUID) -> None:
        await self.record_failure(user_id, 0, None)

    async def mark_email_verified(self, user_id: uuid.UUID) -> None:
        await self._session.execute(
            update(models.User).where(models.User.id == user_id).values(email_verified=True)
        )

    async def set_password(self, user_id: uuid.UUID, password_hash: str) -> None:
        await self._session.execute(
            update(models.User)
            .where(models.User.id == user_id)
            .values(password_hash=password_hash, failed_login_count=0, locked_until=None)
        )


class SessionRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(  # noqa: PLR0913 - one explicit row of session facts
        self,
        user_id: uuid.UUID,
        secret: str,
        now: datetime,
        lifetime: timedelta,
        idle: timedelta,
        ip: str | None,
        user_agent: str | None,
        amr: tuple[str, ...] = ("pwd",),
        acr: str = ACR_PWD,
    ) -> SsoSession:
        row = models.Session(
            id=f"sess_{uuid.uuid4().hex}",
            user_id=user_id,
            secret_hash=sha256_hex(secret),
            auth_time=now,
            amr=list(amr),
            acr=acr,
            ip=ip,
            user_agent=(user_agent or "")[:512] or None,
            created_at=now,
            last_seen_at=now,
            expires_at=now + lifetime,
            idle_expires_at=now + idle,
        )
        self._session.add(row)
        await self._session.flush()
        return _sso(row)

    async def get_valid(self, secret: str, now: datetime, idle: timedelta) -> SsoSession | None:
        stmt = select(models.Session).where(
            models.Session.secret_hash == sha256_hex(secret), models.Session.revoked_at.is_(None)
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        if row is None or aware(row.expires_at) <= now or aware(row.idle_expires_at) <= now:
            return None
        row.last_seen_at = now
        row.idle_expires_at = min(aware(row.expires_at), now + idle)
        return _sso(row)

    async def revoke(self, session_id: str, now: datetime) -> None:
        await self._session.execute(
            update(models.Session)
            .where(models.Session.id == session_id, models.Session.revoked_at.is_(None))
            .values(revoked_at=now)
        )

    async def revoke_all_for_user(self, user_id: uuid.UUID, now: datetime) -> list[str]:
        """Returns the ids of the sessions that were live, so callers can denylist their sid."""
        stmt = select(models.Session.id).where(
            models.Session.user_id == user_id, models.Session.revoked_at.is_(None)
        )
        ids = list((await self._session.execute(stmt)).scalars())
        await self._session.execute(
            update(models.Session)
            .where(models.Session.user_id == user_id, models.Session.revoked_at.is_(None))
            .values(revoked_at=now)
        )
        return ids

    async def list_live(self, user_id: uuid.UUID, now: datetime) -> list[SessionInfo]:
        stmt = (
            select(models.Session)
            .where(
                models.Session.user_id == user_id,
                models.Session.revoked_at.is_(None),
                models.Session.expires_at > now,
            )
            .order_by(models.Session.last_seen_at.desc())
        )
        rows = (await self._session.execute(stmt)).scalars().all()
        return [
            SessionInfo(
                r.id,
                r.user_id,
                r.ip,
                r.user_agent,
                aware(r.created_at),
                aware(r.last_seen_at),
                r.acr,
                tuple(r.amr),
            )
            for r in rows
        ]

    async def get_info(self, session_id: str) -> SessionInfo | None:
        r = await self._session.get(models.Session, session_id)
        if r is None:
            return None
        return SessionInfo(
            r.id, r.user_id, r.ip, r.user_agent, aware(r.created_at),
            aware(r.last_seen_at), r.acr, tuple(r.amr),
        )  # fmt: skip

    async def device_known(
        self, user_id: uuid.UUID, ip: str | None, user_agent: str | None
    ) -> bool:
        """True if this user already signed in from this IP with this user agent."""
        stmt = (
            select(models.Session.id)
            .where(
                models.Session.user_id == user_id,
                models.Session.ip == ip,
                models.Session.user_agent == ((user_agent or "")[:512] or None),
            )
            .limit(1)
        )
        return (await self._session.execute(stmt)).first() is not None

    async def has_any(self, user_id: uuid.UUID) -> bool:
        stmt = select(models.Session.id).where(models.Session.user_id == user_id).limit(1)
        return (await self._session.execute(stmt)).first() is not None

    async def list_all_live(self, limit: int) -> list[SessionInfo]:
        stmt = (
            select(models.Session)
            .where(models.Session.revoked_at.is_(None))
            .order_by(models.Session.last_seen_at.desc())
            .limit(limit)
        )
        rows = (await self._session.execute(stmt)).scalars().all()
        return [
            SessionInfo(
                r.id, r.user_id, r.ip, r.user_agent, aware(r.created_at),
                aware(r.last_seen_at), r.acr, tuple(r.amr),
            )
            for r in rows
        ]  # fmt: skip

    async def is_live(self, session_id: str, now: datetime) -> bool:
        row = await self._session.get(models.Session, session_id)
        return row is not None and row.revoked_at is None and aware(row.expires_at) > now


class AuthRequestRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(
        self, handle: str, client_id: str, params: dict[str, Any], now: datetime, ttl: timedelta
    ) -> None:
        self._session.add(
            models.AuthorizationRequest(
                handle_hash=sha256_hex(handle),
                client_id=client_id,
                params=params,
                created_at=now,
                expires_at=now + ttl,
            )
        )
        await self._session.flush()

    async def get(self, handle: str, now: datetime) -> PendingAuthorization | None:
        row = await self._session.get(models.AuthorizationRequest, sha256_hex(handle))
        if row is None or aware(row.expires_at) <= now:
            return None
        return PendingAuthorization(row.client_id, dict(row.params), row.login_email)

    async def update_params(self, handle: str, params: dict[str, Any]) -> None:
        await self._session.execute(
            update(models.AuthorizationRequest)
            .where(models.AuthorizationRequest.handle_hash == sha256_hex(handle))
            .values(params=params)
        )

    async def set_login_email(self, handle: str, email: str) -> None:
        await self._session.execute(
            update(models.AuthorizationRequest)
            .where(models.AuthorizationRequest.handle_hash == sha256_hex(handle))
            .values(login_email=email)
        )

    async def delete(self, handle: str) -> None:
        row = await self._session.get(models.AuthorizationRequest, sha256_hex(handle))
        if row is not None:
            await self._session.delete(row)


class CodeRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def add(self, code: str, issued: IssuedCode) -> None:
        self._session.add(
            models.AuthorizationCode(
                code_hash=sha256_hex(code),
                client_id=issued.client_id,
                user_id=issued.user_id,
                session_id=issued.session_id,
                redirect_uri=issued.redirect_uri,
                scopes=list(issued.scopes),
                resource=issued.resource,
                code_challenge=issued.code_challenge,
                nonce=issued.nonce,
                auth_time=issued.auth_time,
                family_id=issued.family_id,
                acr=issued.acr,
                amr=list(issued.amr),
                dpop_jkt=issued.dpop_jkt,
                authorization_details=list(issued.authorization_details)
                if issued.authorization_details
                else None,
                expires_at=issued.expires_at,
            )
        )
        await self._session.flush()

    async def consume(self, code: str, now: datetime) -> IssuedCode | None:
        """Atomically mark the code used. Returns None if unknown or already consumed."""
        stmt = (
            update(models.AuthorizationCode)
            .where(
                models.AuthorizationCode.code_hash == sha256_hex(code),
                models.AuthorizationCode.consumed_at.is_(None),
            )
            .values(consumed_at=now)
            .returning(models.AuthorizationCode)
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        if row is None:
            return None
        return IssuedCode(
            client_id=row.client_id,
            user_id=row.user_id,
            session_id=row.session_id,
            redirect_uri=row.redirect_uri,
            scopes=tuple(row.scopes),
            resource=row.resource,
            code_challenge=row.code_challenge,
            nonce=row.nonce,
            auth_time=aware(row.auth_time),
            expires_at=aware(row.expires_at),
            family_id=row.family_id,
            acr=row.acr,
            amr=tuple(row.amr),
            dpop_jkt=row.dpop_jkt,
            authorization_details=tuple(row.authorization_details)
            if row.authorization_details
            else None,
        )

    async def consumed_family(self, code: str) -> str | None:
        """Family of tokens minted from an already-redeemed code, if any (spec §8.4)."""
        row = await self._session.get(models.AuthorizationCode, sha256_hex(code))
        return row.family_id if row is not None and row.consumed_at is not None else None


class ConsentRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def granted_scopes(self, user_id: uuid.UUID, client_pk: uuid.UUID) -> frozenset[str]:
        row = await self._session.get(models.Consent, (user_id, client_pk))
        if row is None or row.revoked_at is not None:
            return frozenset()
        return frozenset(row.scopes)

    async def list_active(self, user_id: uuid.UUID) -> list[GrantedApp]:
        stmt = (
            select(models.Consent, models.Client)
            .join(models.Client, models.Client.id == models.Consent.client_pk)
            .where(models.Consent.user_id == user_id, models.Consent.revoked_at.is_(None))
            .order_by(models.Consent.granted_at.desc())
        )
        return [
            GrantedApp(c.id, c.client_id, c.name, tuple(k.scopes), aware(k.granted_at))
            for k, c in (await self._session.execute(stmt)).all()
        ]

    async def revoke(self, user_id: uuid.UUID, client_pk: uuid.UUID, now: datetime) -> bool:
        result = await self._session.execute(
            update(models.Consent)
            .where(
                models.Consent.user_id == user_id,
                models.Consent.client_pk == client_pk,
                models.Consent.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )
        return bool(result.rowcount)  # type: ignore[attr-defined]

    async def grant(
        self, user_id: uuid.UUID, client_pk: uuid.UUID, scopes: frozenset[str], now: datetime
    ) -> None:
        row = await self._session.get(models.Consent, (user_id, client_pk))
        if row is None:
            self._session.add(
                models.Consent(
                    user_id=user_id, client_pk=client_pk, scopes=sorted(scopes), granted_at=now
                )
            )
        else:
            row.scopes = (
                sorted(set(row.scopes) | scopes) if row.revoked_at is None else sorted(scopes)
            )
            row.revoked_at = None
            row.granted_at = now
        await self._session.flush()


def _user(row: models.User) -> User:
    return User(
        row.id,
        row.email,
        row.display_name,
        row.password_hash,
        row.status,
        row.email_verified,
        row.failed_login_count,
        aware(row.locked_until),
        row.tenant_id,
    )


def _sso(row: models.Session) -> SsoSession:
    return SsoSession(
        id=row.id,
        user_id=row.user_id,
        auth_time=aware(row.auth_time),
        amr=tuple(row.amr),
        acr=row.acr,
    )


class RefreshTokenRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def add(  # noqa: PLR0913 - one explicit row of grant facts
        self,
        token: str,
        grant: RefreshGrant,
        parent_id: uuid.UUID | None,
        now: datetime,
    ) -> None:
        self._session.add(
            models.RefreshToken(
                id=grant.id,
                token_hash=sha256_hex(token),
                family_id=grant.family_id,
                user_id=grant.user_id,
                client_id=grant.client_id,
                session_id=grant.session_id,
                scopes=list(grant.scopes),
                resource=grant.resource,
                auth_time=grant.auth_time,
                acr=grant.acr,
                amr=list(grant.amr),
                dpop_jkt=grant.dpop_jkt,
                authorization_details=list(grant.authorization_details)
                if grant.authorization_details
                else None,
                parent_id=parent_id,
                created_at=now,
                expires_at=grant.expires_at,
                idle_expires_at=grant.idle_expires_at,
            )
        )
        await self._session.flush()

    async def find(self, token: str) -> RefreshGrant | None:
        stmt = select(models.RefreshToken).where(
            models.RefreshToken.token_hash == sha256_hex(token)
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        return None if row is None else _refresh(row)

    async def mark_used(self, token: str, now: datetime) -> bool:
        """Atomic: exactly one caller wins the rotation of a given token."""
        result = await self._session.execute(
            update(models.RefreshToken)
            .where(
                models.RefreshToken.token_hash == sha256_hex(token),
                models.RefreshToken.used_at.is_(None),
                models.RefreshToken.revoked_at.is_(None),
            )
            .values(used_at=now)
        )
        return bool(result.rowcount)  # type: ignore[attr-defined]

    async def revoke_family(self, family_id: str, now: datetime) -> None:
        if not family_id:
            return
        await self._session.execute(
            update(models.RefreshToken)
            .where(
                models.RefreshToken.family_id == family_id,
                models.RefreshToken.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )

    async def revoke_for_user(self, user_id: uuid.UUID, now: datetime) -> None:
        await self._session.execute(
            update(models.RefreshToken)
            .where(models.RefreshToken.user_id == user_id, models.RefreshToken.revoked_at.is_(None))
            .values(revoked_at=now)
        )

    async def revoke_for_user_client(
        self, user_id: uuid.UUID, client_id: str, now: datetime
    ) -> None:
        await self._session.execute(
            update(models.RefreshToken)
            .where(
                models.RefreshToken.user_id == user_id,
                models.RefreshToken.client_id == client_id,
                models.RefreshToken.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )

    async def revoke_for_session(self, session_id: str, now: datetime) -> None:
        await self._session.execute(
            update(models.RefreshToken)
            .where(
                models.RefreshToken.session_id == session_id,
                models.RefreshToken.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )

    async def purge_expired(self, now: datetime) -> int:
        result = await self._session.execute(
            delete(models.RefreshToken).where(models.RefreshToken.expires_at < now)
        )
        return int(result.rowcount or 0)  # type: ignore[attr-defined]


def _refresh(row: models.RefreshToken) -> RefreshGrant:
    return RefreshGrant(
        id=row.id,
        family_id=row.family_id,
        user_id=row.user_id,
        client_id=row.client_id,
        session_id=row.session_id,
        scopes=tuple(row.scopes),
        resource=row.resource,
        auth_time=aware(row.auth_time),
        expires_at=aware(row.expires_at),
        idle_expires_at=aware(row.idle_expires_at),
        used_at=aware(row.used_at),
        revoked_at=aware(row.revoked_at),
        acr=row.acr,
        amr=tuple(row.amr),
        dpop_jkt=row.dpop_jkt,
        authorization_details=tuple(row.authorization_details)
        if row.authorization_details
        else None,
    )


class ParRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(
        self,
        request_uri: str,
        client_id: str,
        params: dict[str, Any],
        now: datetime,
        ttl: timedelta,
    ) -> None:
        self._session.add(
            models.ParRequest(
                request_uri_hash=sha256_hex(request_uri),
                client_id=client_id,
                params=params,
                expires_at=now + ttl,
            )
        )
        await self._session.flush()

    async def consume(
        self, request_uri: str, client_id: str, now: datetime
    ) -> dict[str, Any] | None:
        """Single use, bound to the client that pushed it."""
        result = await self._session.execute(
            update(models.ParRequest)
            .where(
                models.ParRequest.request_uri_hash == sha256_hex(request_uri),
                models.ParRequest.client_id == client_id,
                models.ParRequest.consumed_at.is_(None),
                models.ParRequest.expires_at > now,
            )
            .values(consumed_at=now)
            .returning(models.ParRequest.params)
            .execution_options(synchronize_session=False)
        )
        row = result.scalar_one_or_none()
        return None if row is None else dict(row)

    async def purge_expired(self, now: datetime) -> int:
        result = await self._session.execute(
            delete(models.ParRequest).where(models.ParRequest.expires_at < now)
        )
        return int(result.rowcount or 0)  # type: ignore[attr-defined]

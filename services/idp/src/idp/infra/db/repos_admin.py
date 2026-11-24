"""Repositories for client sessions, roles and the audit log."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import delete, func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from idp.infra.db import models
from idp.infra.db.repositories import aware


class ClientSessionRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def touch(self, session_id: str, client_id: str, now: datetime) -> None:
        stmt = select(models.ClientSession).where(
            models.ClientSession.session_id == session_id,
            models.ClientSession.client_id == client_id,
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        if row is None:
            self._session.add(
                models.ClientSession(
                    session_id=session_id, client_id=client_id, created_at=now, last_seen_at=now
                )
            )
        else:
            row.last_seen_at, row.revoked_at = now, None
        await self._session.flush()

    async def clients_of(self, session_id: str) -> list[str]:
        stmt = select(models.ClientSession.client_id).where(
            models.ClientSession.session_id == session_id,
            models.ClientSession.revoked_at.is_(None),
        )
        return list((await self._session.execute(stmt)).scalars())

    async def revoke_session(self, session_id: str, now: datetime) -> None:
        await self._session.execute(
            update(models.ClientSession)
            .where(
                models.ClientSession.session_id == session_id,
                models.ClientSession.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )

    async def revoke_user_client(self, user_id: uuid.UUID, client_id: str, now: datetime) -> None:
        sessions = select(models.Session.id).where(models.Session.user_id == user_id)
        await self._session.execute(
            update(models.ClientSession)
            .where(
                models.ClientSession.client_id == client_id,
                models.ClientSession.session_id.in_(sessions),
                models.ClientSession.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )


class RoleRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def names_for(self, user_id: uuid.UUID) -> frozenset[str]:
        stmt = (
            select(models.Role.name)
            .join(models.UserRole, models.UserRole.role_id == models.Role.id)
            .where(models.UserRole.user_id == user_id)
        )
        return frozenset((await self._session.execute(stmt)).scalars())

    async def assign(self, user_id: uuid.UUID, role: str) -> None:
        row = (
            await self._session.execute(select(models.Role).where(models.Role.name == role))
        ).scalar_one_or_none()
        if row is None:
            row = models.Role(name=role)
            self._session.add(row)
            await self._session.flush()
        if await self._session.get(models.UserRole, (user_id, row.id)) is None:
            self._session.add(models.UserRole(user_id=user_id, role_id=row.id))
            await self._session.flush()

    async def count_with_role(self, role: str) -> int:
        stmt = (
            select(func.count())
            .select_from(models.UserRole)
            .join(models.Role, models.Role.id == models.UserRole.role_id)
            .where(models.Role.name == role)
        )
        return int((await self._session.execute(stmt)).scalar_one())


class AuditRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def lock_chain(self) -> None:
        """Serialise writers so two requests cannot extend the same chain tip (Postgres)."""
        bind = self._session.get_bind()
        if bind.dialect.name == "postgresql":
            await self._session.execute(text("SELECT pg_advisory_xact_lock(740001)"))

    async def last_hash(self) -> str | None:
        stmt = select(models.AuditLog.hash).order_by(models.AuditLog.seq.desc()).limit(1)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def add(self, row: models.AuditLog) -> None:
        self._session.add(row)
        await self._session.flush()

    async def search(
        self, action: str | None, actor: str | None, limit: int, before_seq: int | None
    ) -> list[models.AuditLog]:
        stmt = select(models.AuditLog).order_by(models.AuditLog.seq.desc()).limit(limit)
        if action:
            stmt = stmt.where(models.AuditLog.action == action)
        if actor:
            stmt = stmt.where(models.AuditLog.actor_id == actor)
        if before_seq:
            stmt = stmt.where(models.AuditLog.seq < before_seq)
        return list((await self._session.execute(stmt)).scalars())

    async def iter_chain(self, batch: int = 500) -> Any:
        last = 0
        while True:
            stmt = (
                select(models.AuditLog)
                .where(models.AuditLog.seq > last)
                .order_by(models.AuditLog.seq)
                .limit(batch)
            )
            rows = list((await self._session.execute(stmt)).scalars())
            if not rows:
                return
            for row in rows:
                yield row
            last = rows[-1].seq


class ApprovalRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(
        self, action: str, payload: dict[str, Any], requester: str, expires_at: datetime
    ) -> models.Approval:
        row = models.Approval(
            action=action, payload=payload, requested_by=requester, expires_at=expires_at
        )
        self._session.add(row)
        await self._session.flush()
        return row

    async def get(self, approval_id: uuid.UUID) -> models.Approval | None:
        return await self._session.get(models.Approval, approval_id)

    async def list_recent(self, limit: int) -> list[models.Approval]:
        stmt = select(models.Approval).order_by(models.Approval.created_at.desc()).limit(limit)
        return list((await self._session.execute(stmt)).scalars())

    async def decide(
        self, approval_id: uuid.UUID, status: str, decider: str, now: datetime
    ) -> bool:
        """Atomic: only a still-pending, unexpired approval can be decided, once."""
        result = await self._session.execute(
            update(models.Approval)
            .where(
                models.Approval.id == approval_id,
                models.Approval.status == "pending",
                models.Approval.expires_at > now,
            )
            .values(status=status, decided_by=decider, decided_at=now)
            .execution_options(synchronize_session=False)
        )
        return bool(result.rowcount)  # type: ignore[attr-defined]

    async def pending_count(self, now: datetime) -> int:
        stmt = (
            select(func.count())
            .select_from(models.Approval)
            .where(models.Approval.status == "pending", models.Approval.expires_at > now)
        )
        return int((await self._session.execute(stmt)).scalar_one())


class UserAdminRepository:
    """Queries the admin plane needs over users (never returns password hashes)."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def search(self, query: str | None, limit: int) -> list[models.User]:
        stmt = select(models.User).order_by(models.User.created_at.desc()).limit(limit)
        if query:
            stmt = stmt.where(models.User.email.like(f"%{query.lower()}%"))
        return list((await self._session.execute(stmt)).scalars())

    async def set_status(self, user_id: uuid.UUID, status: str) -> bool:
        result = await self._session.execute(
            update(models.User)
            .where(models.User.id == user_id)
            .values(status=status, locked_until=None, failed_login_count=0)
        )
        return bool(result.rowcount)  # type: ignore[attr-defined]

    async def wipe_second_factors(self, user_id: uuid.UUID) -> None:
        for model in (models.TotpCredential, models.RecoveryCode, models.WebauthnCredential):
            await self._session.execute(delete(model).where(model.user_id == user_id))


__all__ = [
    "ApprovalRepository",
    "AuditRepository",
    "ClientSessionRepository",
    "RoleRepository",
    "UserAdminRepository",
    "aware",
]

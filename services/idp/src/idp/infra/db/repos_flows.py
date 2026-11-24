"""Repositories for token-exchange policies and device-authorization state."""

import uuid
from datetime import datetime

from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from idp.domain.entities import DeviceAuthorization, ExchangePolicyRule
from idp.infra.crypto.hashing import sha256_hex
from idp.infra.db import models
from idp.infra.db.repositories import aware

MAX_FAILED_LOOKUPS = 5


class ExchangePolicyRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def find(self, actor_client_id: str, audience: str) -> ExchangePolicyRule | None:
        stmt = select(models.ExchangePolicy).where(
            models.ExchangePolicy.actor_client_id == actor_client_id,
            models.ExchangePolicy.allowed_audience == audience,
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        if row is None:
            return None
        return ExchangePolicyRule(
            row.actor_client_id, row.allowed_audience, frozenset(row.allowed_scopes)
        )

    async def list_all(self) -> list[ExchangePolicyRule]:
        rows = (await self._session.execute(select(models.ExchangePolicy))).scalars().all()
        return [
            ExchangePolicyRule(
                r.actor_client_id,
                r.allowed_audience,
                frozenset(r.allowed_scopes),
                frozenset(r.requires_subject_scopes or []),
            )
            for r in rows
        ]

    async def add(self, rule: ExchangePolicyRule) -> bool:
        try:
            async with self._session.begin_nested():
                self._session.add(
                    models.ExchangePolicy(
                        actor_client_id=rule.actor_client_id,
                        allowed_audience=rule.allowed_audience,
                        allowed_scopes=sorted(rule.allowed_scopes),
                        requires_subject_scopes=sorted(rule.requires_subject_scopes),
                    )
                )
                await self._session.flush()
        except IntegrityError:
            return False
        return True

    async def delete(self, actor_client_id: str, audience: str) -> bool:
        result = await self._session.execute(
            delete(models.ExchangePolicy).where(
                models.ExchangePolicy.actor_client_id == actor_client_id,
                models.ExchangePolicy.allowed_audience == audience,
            )
        )
        return bool(result.rowcount)  # type: ignore[attr-defined]


class DeviceCodeRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(  # noqa: PLR0913 - one explicit row
        self,
        device_code: str,
        user_code: str,
        client_id: str,
        scopes: list[str],
        resource: str,
        interval: int,
        expires_at: datetime,
    ) -> bool:
        try:
            async with self._session.begin_nested():
                self._session.add(
                    models.DeviceCode(
                        device_code_hash=sha256_hex(device_code),
                        user_code=user_code,
                        client_id=client_id,
                        scopes=scopes,
                        resource=resource,
                        interval=interval,
                        expires_at=expires_at,
                    )
                )
                await self._session.flush()
        except IntegrityError:
            return False  # user_code collision: the caller draws another
        return True

    async def by_device_code(self, device_code: str) -> DeviceAuthorization | None:
        row = await self._session.get(models.DeviceCode, sha256_hex(device_code))
        return None if row is None else _device(row)

    async def by_user_code(self, user_code: str, now: datetime) -> DeviceAuthorization | None:
        """Pending, unexpired, and not locked by repeated misses."""
        stmt = select(models.DeviceCode).where(
            models.DeviceCode.user_code == user_code,
            models.DeviceCode.status == "pending",
            models.DeviceCode.expires_at > now,
            models.DeviceCode.failed_lookups < MAX_FAILED_LOOKUPS,
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        return None if row is None else _device(row)

    async def decide(  # noqa: PLR0913
        self,
        user_code: str,
        status: str,
        user_id: uuid.UUID,
        session: tuple[str, datetime, str, tuple[str, ...]],
    ) -> bool:
        sid, auth_time, acr, amr = session
        result = await self._session.execute(
            update(models.DeviceCode)
            .where(models.DeviceCode.user_code == user_code, models.DeviceCode.status == "pending")
            .values(
                status=status,
                user_id=user_id,
                session_id=sid,
                auth_time=auth_time,
                acr=acr,
                amr=list(amr),
            )
        )
        return bool(result.rowcount)  # type: ignore[attr-defined]

    async def touch_poll(self, device_code: str, now: datetime, interval: int) -> None:
        await self._session.execute(
            update(models.DeviceCode)
            .where(models.DeviceCode.device_code_hash == sha256_hex(device_code))
            .values(last_polled_at=now, interval=interval)
        )

    async def consume(self, device_code: str, now: datetime) -> bool:
        result = await self._session.execute(
            update(models.DeviceCode)
            .where(
                models.DeviceCode.device_code_hash == sha256_hex(device_code),
                models.DeviceCode.status == "approved",
                models.DeviceCode.consumed_at.is_(None),
            )
            .values(consumed_at=now)
        )
        return bool(result.rowcount)  # type: ignore[attr-defined]

    async def note_failed_lookup(self, user_code: str) -> None:
        await self._session.execute(
            update(models.DeviceCode)
            .where(models.DeviceCode.user_code == user_code)
            .values(failed_lookups=models.DeviceCode.failed_lookups + 1)
        )

    async def purge_expired(self, now: datetime) -> int:
        result = await self._session.execute(
            delete(models.DeviceCode).where(models.DeviceCode.expires_at < now)
        )
        return int(result.rowcount or 0)  # type: ignore[attr-defined]


def _device(row: models.DeviceCode) -> DeviceAuthorization:
    return DeviceAuthorization(
        client_id=row.client_id,
        user_code=row.user_code,
        scopes=tuple(row.scopes),
        resource=row.resource,
        status=row.status,
        user_id=row.user_id,
        session_id=row.session_id,
        auth_time=aware(row.auth_time),
        acr=row.acr,
        amr=tuple(row.amr),
        interval=row.interval,
        expires_at=aware(row.expires_at),
        last_polled_at=aware(row.last_polled_at),
        consumed_at=aware(row.consumed_at),
    )

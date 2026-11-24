"""Repositories for second factors and e-mail tokens (spec §7.1)."""

import uuid
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from idp.infra.crypto.hashing import sha256_hex
from idp.infra.db import models
from idp.infra.db.repositories import aware


@dataclass(frozen=True)
class Totp:
    id: uuid.UUID
    secret_enc: bytes
    confirmed: bool
    last_used_step: int | None


@dataclass(frozen=True)
class Passkey:
    id: uuid.UUID
    credential_id: bytes
    public_key: bytes
    sign_count: int
    transports: tuple[str, ...]
    name: str
    last_used_at: datetime | None


class TotpRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get(self, user_id: uuid.UUID) -> Totp | None:
        row = (
            await self._session.execute(
                select(models.TotpCredential).where(models.TotpCredential.user_id == user_id)
            )
        ).scalar_one_or_none()
        if row is None:
            return None
        return Totp(row.id, row.secret_enc, row.confirmed_at is not None, row.last_used_step)

    async def replace_pending(self, user_id: uuid.UUID, secret_enc: bytes) -> None:
        await self._session.execute(
            delete(models.TotpCredential).where(models.TotpCredential.user_id == user_id)
        )
        self._session.add(models.TotpCredential(user_id=user_id, secret_enc=secret_enc))
        await self._session.flush()

    async def confirm(self, user_id: uuid.UUID, step: int, now: datetime) -> None:
        await self._session.execute(
            update(models.TotpCredential)
            .where(models.TotpCredential.user_id == user_id)
            .values(confirmed_at=now, last_used_step=step)
        )

    async def advance_step(self, user_id: uuid.UUID, step: int) -> bool:
        """Atomic replay guard: a time step can be used once (RFC 6238 §5.2)."""
        result = await self._session.execute(
            update(models.TotpCredential)
            .where(
                models.TotpCredential.user_id == user_id,
                (models.TotpCredential.last_used_step.is_(None))
                | (models.TotpCredential.last_used_step < step),
            )
            .values(last_used_step=step)
        )
        return bool(result.rowcount)  # type: ignore[attr-defined]

    async def delete(self, user_id: uuid.UUID) -> None:
        await self._session.execute(
            delete(models.TotpCredential).where(models.TotpCredential.user_id == user_id)
        )


class RecoveryCodeRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def replace_all(self, user_id: uuid.UUID, codes: list[str]) -> None:
        await self._session.execute(
            delete(models.RecoveryCode).where(models.RecoveryCode.user_id == user_id)
        )
        for code in codes:
            self._session.add(models.RecoveryCode(user_id=user_id, code_hash=sha256_hex(code)))
        await self._session.flush()

    async def consume(self, user_id: uuid.UUID, code: str, now: datetime) -> bool:
        result = await self._session.execute(
            update(models.RecoveryCode)
            .where(
                models.RecoveryCode.user_id == user_id,
                models.RecoveryCode.code_hash == sha256_hex(code),
                models.RecoveryCode.used_at.is_(None),
            )
            .values(used_at=now)
        )
        return bool(result.rowcount)  # type: ignore[attr-defined]

    async def remaining(self, user_id: uuid.UUID) -> int:
        stmt = select(func.count()).where(
            models.RecoveryCode.user_id == user_id, models.RecoveryCode.used_at.is_(None)
        )
        return int((await self._session.execute(stmt)).scalar_one())

    async def delete_all(self, user_id: uuid.UUID) -> None:
        await self._session.execute(
            delete(models.RecoveryCode).where(models.RecoveryCode.user_id == user_id)
        )


class PasskeyRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def list_for_user(self, user_id: uuid.UUID) -> list[Passkey]:
        rows = (
            (
                await self._session.execute(
                    select(models.WebauthnCredential)
                    .where(models.WebauthnCredential.user_id == user_id)
                    .order_by(models.WebauthnCredential.created_at)
                )
            )
            .scalars()
            .all()
        )
        return [_passkey(r) for r in rows]

    async def get_by_credential_id(
        self, user_id: uuid.UUID, credential_id: bytes
    ) -> Passkey | None:
        row = (
            await self._session.execute(
                select(models.WebauthnCredential).where(
                    models.WebauthnCredential.user_id == user_id,
                    models.WebauthnCredential.credential_id == credential_id,
                )
            )
        ).scalar_one_or_none()
        return None if row is None else _passkey(row)

    async def add(  # noqa: PLR0913
        self,
        user_id: uuid.UUID,
        credential_id: bytes,
        public_key: bytes,
        sign_count: int,
        transports: list[str],
        name: str,
    ) -> None:
        self._session.add(
            models.WebauthnCredential(
                user_id=user_id,
                credential_id=credential_id,
                public_key=public_key,
                sign_count=sign_count,
                transports=transports,
                name=name[:100],
            )
        )
        await self._session.flush()

    async def touch(self, passkey_id: uuid.UUID, sign_count: int, now: datetime) -> None:
        await self._session.execute(
            update(models.WebauthnCredential)
            .where(models.WebauthnCredential.id == passkey_id)
            .values(sign_count=sign_count, last_used_at=now)
        )

    async def delete(self, user_id: uuid.UUID, passkey_id: uuid.UUID) -> None:
        await self._session.execute(
            delete(models.WebauthnCredential).where(
                models.WebauthnCredential.id == passkey_id,
                models.WebauthnCredential.user_id == user_id,
            )
        )


class EmailTokenRepository:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def add(self, user_id: uuid.UUID, purpose: str, token: str, expires_at: datetime) -> None:
        self._session.add(
            models.EmailToken(
                user_id=user_id,
                purpose=purpose,
                token_hash=sha256_hex(token),
                expires_at=expires_at,
            )
        )
        await self._session.flush()

    async def consume(self, purpose: str, token: str, now: datetime) -> uuid.UUID | None:
        """Single use, purpose-bound: returns the owner or None."""
        result = await self._session.execute(
            update(models.EmailToken)
            .where(
                models.EmailToken.token_hash == sha256_hex(token),
                models.EmailToken.purpose == purpose,
                models.EmailToken.used_at.is_(None),
                models.EmailToken.expires_at > now,
            )
            .values(used_at=now)
            .returning(models.EmailToken.user_id)
            .execution_options(synchronize_session=False)
        )
        return result.scalar_one_or_none()

    async def purge_expired(self, now: datetime) -> int:
        result = await self._session.execute(
            delete(models.EmailToken).where(models.EmailToken.expires_at < now)
        )
        return int(result.rowcount or 0)  # type: ignore[attr-defined]


def _passkey(row: models.WebauthnCredential) -> Passkey:
    return Passkey(
        row.id,
        row.credential_id,
        row.public_key,
        row.sign_count,
        tuple(row.transports),
        row.name,
        aware(row.last_used_at),
    )

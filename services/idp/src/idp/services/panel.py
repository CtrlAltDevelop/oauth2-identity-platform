"""Read models for the admin panel (spec §31.4): counts and lists, never secrets."""

from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from idp.infra.db import models

STEP_UP_MAX_AGE = 300  # seconds, spec §29.1


@dataclass(frozen=True)
class Stats:
    clients_by_status: dict[str, int]
    live_sessions: int
    users: int
    audit_rows: int


async def collect_stats(db: AsyncSession) -> Stats:
    by_status = dict(
        (
            await db.execute(
                select(models.Client.status, func.count()).group_by(models.Client.status)
            )
        ).all()
    )
    now = datetime.now(UTC)
    live = (
        await db.execute(
            select(func.count())
            .select_from(models.Session)
            .where(models.Session.revoked_at.is_(None), models.Session.expires_at > now)
        )
    ).scalar_one()
    users = (await db.execute(select(func.count()).select_from(models.User))).scalar_one()
    audit = (await db.execute(select(func.count()).select_from(models.AuditLog))).scalar_one()
    return Stats(by_status, int(live), int(users), int(audit))


def is_fresh(auth_time: datetime, now: datetime | None = None) -> bool:
    return ((now or datetime.now(UTC)) - auth_time).total_seconds() <= STEP_UP_MAX_AGE

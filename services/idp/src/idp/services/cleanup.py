"""Periodic purge of expired rows (spec §7.3). Codes and sessions keep a grace period so that
code-reuse and stale-cookie signals still resolve to something recognisable."""

import asyncio
from datetime import UTC, datetime, timedelta

import structlog
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from idp.infra.db import models
from idp.infra.db.repos_auth import RefreshTokenRepository

log = structlog.get_logger()
GRACE = timedelta(days=1)
DELETE_GRACE = timedelta(days=7)  # how long a deleted app can still be restored


async def purge_expired(
    session: AsyncSession, now: datetime, delete_grace: timedelta = DELETE_GRACE
) -> dict[str, int]:
    cutoff = now - GRACE
    counts = {"refresh_tokens": await RefreshTokenRepository(session).purge_expired(now)}
    for name, model in (
        ("authorization_codes", models.AuthorizationCode),
        ("authorization_requests", models.AuthorizationRequest),
        ("sessions", models.Session),
        ("par_requests", models.ParRequest),
        ("device_codes", models.DeviceCode),
    ):
        result = await session.execute(delete(model).where(model.expires_at < cutoff))
        counts[name] = int(result.rowcount or 0)  # type: ignore[attr-defined]
    counts["clients_deleted"] = await finalize_deleted_clients(session, now, delete_grace)
    return counts


async def finalize_deleted_clients(session: AsyncSession, now: datetime, grace: timedelta) -> int:
    """Phase two of a delete (spec §28.4): after the grace period the client is gone for good
    and its secrets are revoked. The row stays (audit references it)."""
    stale = (
        (
            await session.execute(
                select(models.Client).where(
                    models.Client.status == "deleting", models.Client.updated_at < now - grace
                )
            )
        )
        .scalars()
        .all()
    )
    for client in stale:
        client.status = "deleted"
        await session.execute(
            update(models.ClientSecret)
            .where(
                models.ClientSecret.client_pk == client.id, models.ClientSecret.revoked_at.is_(None)
            )
            .values(revoked_at=now)
        )
    return len(stale)


async def run_cleanup_loop(
    sessionmaker: async_sessionmaker[AsyncSession], interval_seconds: int
) -> None:
    while True:
        await asyncio.sleep(interval_seconds)
        try:
            async with sessionmaker() as session, session.begin():
                counts = await purge_expired(session, datetime.now(UTC))
            log.info("cleanup.done", **counts)
        except Exception:  # keep the job alive; the next tick retries
            log.exception("cleanup.failed")

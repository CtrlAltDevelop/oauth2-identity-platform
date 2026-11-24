"""Simple anomaly signal (spec §10.8, §12.3): a sign-in from a device never seen before."""

from idp.domain.entities import User
from idp.infra.db.repos_auth import SessionRepository
from idp.infra.mailer import Mailer


async def alert_if_new_device(
    sessions: SessionRepository, mailer: Mailer, user: User, ip: str | None, user_agent: str | None
) -> bool:
    """The first sign-in stays quiet (nothing to compare with). Call before the session exists."""
    if not await sessions.has_any(user.id) or await sessions.device_known(user.id, ip, user_agent):
        return False
    await mailer.send(
        user.email,
        "New sign-in to your account",
        f"We saw a sign-in from a device we don't recognise (IP {ip or 'unknown'}).\n"
        "If this was you, nothing to do. If not, change your password now: "
        "that signs out every session.",
    )
    return True

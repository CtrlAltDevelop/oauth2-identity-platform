"""Operator commands. `python -m idp.cli create-admin you@example.com` (spec §31.5)."""

import argparse
import asyncio
import secrets
import sys
from datetime import UTC, datetime, timedelta

from idp.config import get_settings
from idp.infra.db.repos_admin import AuditRepository, RoleRepository, UserAdminRepository
from idp.infra.db.repos_auth import RefreshTokenRepository, SessionRepository, UserRepository
from idp.infra.db.repos_mfa import EmailTokenRepository
from idp.infra.db.session import create_all, create_engine, create_sessionmaker
from idp.services.audit import AuditService
from idp.services.users import normalise_email

ADMIN_ROLE = "admin"
ENROLL_TTL = timedelta(hours=24)
CONFIRM_PHRASE = "create another admin"


async def create_admin(email: str, force: bool, confirmation: str = "") -> str:
    """Creates the user with no password; returns a one-time link to set it. MFA comes next."""
    settings = get_settings()
    normalised = normalise_email(email, not settings.is_https)
    if normalised is None:
        raise SystemExit("not a valid email address")
    engine = create_engine(settings.database_url)
    if settings.is_lite:
        await create_all(engine)
    sessionmaker = create_sessionmaker(engine)
    try:
        async with sessionmaker() as db, db.begin():
            roles = RoleRepository(db)
            if await roles.count_with_role(ADMIN_ROLE) and not force:
                raise SystemExit("an admin already exists; pass --force to add another")
            if force and confirmation.strip() != CONFIRM_PHRASE:
                raise SystemExit("not confirmed")
            users = UserRepository(db)
            user = await users.get_by_email(normalised)
            if user is None:
                user = await users.create(
                    normalised, normalised.split("@")[0], "!"
                )  # unusable hash
            if user is None:
                raise SystemExit("could not create the user")
            # an account that existed before may be someone else's: drop everything it holds
            await UserAdminRepository(db).wipe_second_factors(user.id)
            await SessionRepository(db).revoke_all_for_user(user.id, datetime.now(UTC))
            await RefreshTokenRepository(db).revoke_for_user(user.id, datetime.now(UTC))
            await users.set_password(user.id, "!")  # no password until the link is used
            await users.mark_email_verified(user.id)
            await roles.assign(user.id, ADMIN_ROLE)
            token = secrets.token_urlsafe(32)
            await EmailTokenRepository(db).add(
                user.id, "reset", token, datetime.now(UTC) + ENROLL_TTL
            )
            await AuditService(AuditRepository(db)).record(
                "admin.bootstrap", ("system", "cli"), target=("user", str(user.id))
            )
    finally:
        await engine.dispose()
    return f"{settings.issuer}/reset?token={token}"


def main() -> None:
    parser = argparse.ArgumentParser(prog="idp.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    admin = sub.add_parser("create-admin", help="create the first admin and print a setup link")
    admin.add_argument("email")
    admin.add_argument("--force", action="store_true", help="add another admin")
    args = parser.parse_args()
    if args.command == "create-admin":
        confirmation = (
            input(f'type "{CONFIRM_PHRASE}" to continue: ') if args.force else ""
        )  # asked before any database work
        link = asyncio.run(create_admin(args.email, args.force, confirmation))
        sys.stdout.write(
            f"Open this link (valid 24 h, once) to set a password:\n{link}\n"
            "Then sign in at /account/login and set up two-step verification: "
            "the panel at /panel requires it.\n"
        )


if __name__ == "__main__":
    main()

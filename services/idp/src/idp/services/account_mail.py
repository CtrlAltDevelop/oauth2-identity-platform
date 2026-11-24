"""E-mail verification and password recovery (spec §10.8, §29.4). Tokens are single use."""

import secrets
import uuid
from datetime import UTC, datetime, timedelta

from idp.domain.entities import User
from idp.infra.db.repos_admin import UserAdminRepository
from idp.infra.db.repos_auth import RefreshTokenRepository, SessionRepository, UserRepository
from idp.infra.db.repos_mfa import EmailTokenRepository
from idp.infra.denylist import Denylist, sid_key
from idp.infra.mailer import Mailer
from idp.services.users import UserService, normalise_email, validate_password

TOKEN_BYTES = 32
VERIFY_TTL = timedelta(hours=24)
RESET_TTL = timedelta(minutes=30)
SID_DENY_SECONDS = 900  # the longest an access token can outlive its session


class AccountMailService:
    def __init__(  # noqa: PLR0913 - collaborators are explicit
        self,
        users: UserRepository,
        tokens: EmailTokenRepository,
        mailer: Mailer,
        sessions: SessionRepository,
        refresh: RefreshTokenRepository,
        denylist: Denylist,
        issuer: str,
        allow_test_domains: bool,
        admin_users: UserAdminRepository,
    ) -> None:
        self._users, self._tokens, self._mailer = users, tokens, mailer
        self._sessions, self._refresh, self._denylist = sessions, refresh, denylist
        self._issuer, self._allow_test = issuer, allow_test_domains
        self._admin_users = admin_users

    async def send_verification(self, user: User) -> None:
        if user.email_verified:
            return
        token = await self._issue(user, "verify", VERIFY_TTL)
        await self._mailer.send(
            user.email,
            "Confirm your email address",
            f"Confirm your address by opening:\n{self._issuer}/verify-email?token={token}\n\n"
            "If you did not create an account you can ignore this message.",
        )

    async def send_already_registered(self, email: str) -> None:
        await self._mailer.send(
            email,
            "You already have an account",
            f"Someone tried to register with this address. You already have an account:\n"
            f"{self._issuer}/account/login\nForgot the password? {self._issuer}/forgot\n\n"
            "If this was not you, no action is needed.",
        )

    async def verify(self, token: str) -> bool:
        user_id = await self._tokens.consume("verify", token, datetime.now(UTC))
        if user_id is None:
            return False
        await self._users.mark_email_verified(user_id)
        return True

    async def request_reset(self, email: str) -> None:
        """Silent for unknown addresses: the caller always shows the same message."""
        normalised = normalise_email(email, self._allow_test)
        user = await self._users.get_by_email(normalised) if normalised else None
        if user is None or not user.is_active:
            return
        token = await self._issue(user, "reset", RESET_TTL)
        await self._mailer.send(
            user.email,
            "Reset your password",
            f"Choose a new password (valid 30 minutes):\n{self._issuer}/reset?token={token}\n\n"
            "If you did not ask for this you can ignore this message.",
        )

    async def reset_password(
        self, token: str, new_password: str, users: UserService
    ) -> uuid.UUID | None:
        """Sets the password, then ends every session and refresh family of the account."""
        validate_password(new_password)  # before the token is spent: a typo must not burn it
        now = datetime.now(UTC)
        user_id = await self._tokens.consume("reset", token, now)
        if user_id is None:
            return None
        user = await self._users.get_by_id(user_id)
        if user is None:
            return None
        await users.set_password(user, new_password)
        if not user.email_verified:
            # the account may have been registered (and its factors enrolled) by someone else
            await self._admin_users.wipe_second_factors(user_id)
        return user_id  # the route ends every session (back-channel logout included)

    async def revoke_everything(self, user_id) -> None:  # type: ignore[no-untyped-def]
        now = datetime.now(UTC)
        for sid in await self._sessions.revoke_all_for_user(user_id, now):
            await self._denylist.deny(sid_key(sid), SID_DENY_SECONDS)
        await self._refresh.revoke_for_user(user_id, now)

    async def _issue(self, user: User, purpose: str, ttl: timedelta) -> str:
        token = secrets.token_urlsafe(TOKEN_BYTES)
        await self._tokens.add(user.id, purpose, token, datetime.now(UTC) + ttl)
        return token

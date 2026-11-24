from datetime import UTC, datetime, timedelta

from email_validator import EmailNotValidError, validate_email

from idp.domain.entities import User
from idp.infra.crypto.hashing import (
    burn_verification_time_async,
    hash_secret_async,
    verify_secret_async,
)
from idp.infra.db.repos_auth import UserRepository

MIN_PASSWORD_LENGTH = 12  # length, not composition rules (spec §29.4)
MAX_PASSWORD_LENGTH = 128
MAX_DISPLAY_NAME = 100


LOCKOUT_THRESHOLD = 5
LOCKOUT_BASE_SECONDS = 30
LOCKOUT_MAX_SECONDS = 15 * 60


class RegistrationError(Exception):
    """User-presentable registration failure."""


class AddressTaken(Exception):
    """The address already has an account. Never shown to the visitor: they get the same page
    as a new sign-up, and the account owner gets an e-mail instead."""

    def __init__(self, email: str) -> None:
        super().__init__("address taken")
        self.email = email


def validate_password(password: str) -> None:
    if not MIN_PASSWORD_LENGTH <= len(password) <= MAX_PASSWORD_LENGTH:
        raise RegistrationError(
            f"Use a password of {MIN_PASSWORD_LENGTH} to {MAX_PASSWORD_LENGTH} characters."
        )


def _locked_until(failures: int, now: datetime) -> datetime | None:
    if failures < LOCKOUT_THRESHOLD:
        return None
    delay = min(LOCKOUT_BASE_SECONDS * 2 ** (failures - LOCKOUT_THRESHOLD), LOCKOUT_MAX_SECONDS)
    return now + timedelta(seconds=delay)


def normalise_email(raw: str, allow_test_domains: bool = False) -> str | None:
    """`allow_test_domains` admits reserved names like example.test (dev/lite only)."""
    try:
        result = validate_email(
            raw.strip(), check_deliverability=False, test_environment=allow_test_domains
        )
        return result.normalized.lower()
    except EmailNotValidError:
        return None


class UserService:
    def __init__(self, users: UserRepository, allow_test_domains: bool = False) -> None:
        self._users = users
        self._allow_test = allow_test_domains

    async def register(self, email: str, password: str, display_name: str) -> User:
        normalised = normalise_email(email, self._allow_test)
        if normalised is None:
            raise RegistrationError("Enter a valid email address.")
        validate_password(password)
        password_hash = await hash_secret_async(password)
        name = display_name.strip()[:MAX_DISPLAY_NAME] or normalised.split("@")[0]
        user = await self._users.create(normalised, name, password_hash)
        if user is None:
            raise AddressTaken(normalised)
        return user

    async def authenticate(self, email: str, password: str) -> User | None:
        """Same work and same answer for unknown email, wrong password and a locked account."""
        normalised = normalise_email(email, self._allow_test)
        user = await self._users.get_by_email(normalised) if normalised else None
        if user is None or user.password_hash is None:
            await burn_verification_time_async(password)
            return None
        correct = await verify_secret_async(user.password_hash, password)
        now = datetime.now(UTC)
        if user.locked_until is not None and user.locked_until > now:
            return None  # even the right password is refused while locked, and is not counted
        if not correct:
            await self.record_failure(user)
            return None
        if not user.is_active:
            return None
        return user  # the counter is cleared when sign-in completes (a second factor may be owed)

    async def record_failure(self, user: User) -> None:
        """Progressive lockout (spec §13.5): from 5 failures, 30 s doubling up to 15 min."""
        count = user.failed_login_count + 1
        await self._users.record_failure(user.id, count, _locked_until(count, datetime.now(UTC)))

    async def record_success(self, user: User) -> None:
        if user.failed_login_count or user.locked_until:
            await self._users.record_success(user.id)

    async def set_password(self, user: User, password: str) -> None:
        validate_password(password)
        await self._users.set_password(user.id, await hash_secret_async(password))

"""TOTP (RFC 6238) and recovery codes. Crypto is pyotp + AES-GCM; nothing hand-rolled."""

import hmac
import secrets
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

import pyotp
import segno

from idp.domain.entities import User
from idp.infra.crypto.keystore import seal, unseal
from idp.infra.db.repos_mfa import PasskeyRepository, RecoveryCodeRepository, TotpRepository

TOTP_WINDOW = 1  # accept the previous and next 30 s step for clock drift
TOTP_PERIOD = 30
RECOVERY_CODE_COUNT = 10
RECOVERY_GROUPS = 4  # 4 x 5 hex chars = 80 bits per code


@dataclass(frozen=True)
class Enrollment:
    secret: str
    uri: str
    qr_svg: str


def _normalise_code(raw: str) -> str:
    return "".join(raw.split()).lower().replace("-", "")


def format_recovery_code(raw_hex: str) -> str:
    return "-".join(raw_hex[i : i + 5] for i in range(0, len(raw_hex), 5))


class MfaService:
    def __init__(  # noqa: PLR0913 - collaborators are explicit
        self,
        totp: TotpRepository,
        recovery: RecoveryCodeRepository,
        passkeys: PasskeyRepository,
        master_key: bytes,
        issuer_name: str,
    ) -> None:
        self._totp, self._recovery, self._passkeys = totp, recovery, passkeys
        self._master_key, self._issuer_name = master_key, issuer_name

    async def has_second_factor(self, user_id: uuid.UUID) -> bool:
        totp = await self._totp.get(user_id)
        return bool(totp and totp.confirmed) or bool(await self._passkeys.list_for_user(user_id))

    async def has_totp(self, user_id: uuid.UUID) -> bool:
        totp = await self._totp.get(user_id)
        return bool(totp and totp.confirmed)

    async def begin_enrollment(self, user: User) -> Enrollment | None:
        """None while an authenticator is active: remove it first (that asks for the password)."""
        if await self.has_totp(user.id):
            return None
        secret = pyotp.random_base32()
        blob = seal(self._master_key, secret.encode(), str(user.id).encode())
        await self._totp.replace_pending(user.id, blob)
        uri = pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name=self._issuer_name)
        return Enrollment(secret, uri, segno.make(uri).svg_inline(scale=4, dark="#000"))

    async def current_enrollment(self, user: User) -> Enrollment | None:
        totp = await self._totp.get(user.id)
        if totp is None or totp.confirmed:
            return None
        secret = unseal(self._master_key, totp.secret_enc, str(user.id).encode()).decode()
        uri = pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name=self._issuer_name)
        return Enrollment(secret, uri, segno.make(uri).svg_inline(scale=4, dark="#000"))

    async def confirm_enrollment(self, user: User, code: str) -> list[str] | None:
        """Proves the authenticator works; returns the one-time recovery codes."""
        totp = await self._totp.get(user.id)
        if totp is None or totp.confirmed:
            return None
        step = self._match_step(user.id, totp.secret_enc, code)
        if step is None:
            return None
        await self._totp.confirm(user.id, step, datetime.now(UTC))
        return await self.new_recovery_codes(user.id)

    async def verify_totp(self, user_id: uuid.UUID, code: str) -> bool:
        totp = await self._totp.get(user_id)
        if totp is None or not totp.confirmed:
            return False
        step = self._match_step(user_id, totp.secret_enc, code)
        # the codes are one-time: a replayed step is refused even though it is "correct"
        return step is not None and await self._totp.advance_step(user_id, step)

    async def verify_recovery(self, user_id: uuid.UUID, code: str) -> bool:
        return await self._recovery.consume(user_id, _normalise_code(code), datetime.now(UTC))

    async def new_recovery_codes(self, user_id: uuid.UUID) -> list[str]:
        raw = [secrets.token_hex(RECOVERY_GROUPS * 5 // 2) for _ in range(RECOVERY_CODE_COUNT)]
        await self._recovery.replace_all(user_id, raw)
        return [format_recovery_code(code) for code in raw]

    async def recovery_remaining(self, user_id: uuid.UUID) -> int:
        return await self._recovery.remaining(user_id)

    async def disable_totp(self, user_id: uuid.UUID) -> None:
        await self._totp.delete(user_id)
        if not await self._passkeys.list_for_user(user_id):
            await self._recovery.delete_all(user_id)

    def _match_step(self, user_id: uuid.UUID, secret_enc: bytes, code: str) -> int | None:
        candidate = "".join(code.split())
        if not (candidate.isdigit() and len(candidate) == 6):  # noqa: PLR2004 - RFC 6238 default
            return None
        secret = unseal(self._master_key, secret_enc, str(user_id).encode()).decode()
        totp = pyotp.TOTP(secret, interval=TOTP_PERIOD)
        current = int(time.time()) // TOTP_PERIOD
        for step in range(current - TOTP_WINDOW, current + TOTP_WINDOW + 1):
            if hmac.compare_digest(totp.generate_otp(step), candidate):
                return step
        return None

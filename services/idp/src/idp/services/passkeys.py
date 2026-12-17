"""WebAuthn registration and authentication (W3C L2) via py_webauthn. Challenges are single-use."""

import json
import uuid
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from webauthn import (
    base64url_to_bytes,
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from idp.domain.entities import User
from idp.infra.challenges import ChallengeStore
from idp.infra.db.repos_mfa import PasskeyRepository

CHALLENGE_TTL = 300
MAX_PASSKEYS = 10


def _key(purpose: str, context: str) -> str:
    return f"webauthn:challenge:{purpose}:{context}"


class PasskeyService:
    def __init__(
        self, passkeys: PasskeyRepository, challenges: ChallengeStore, issuer: str, rp_name: str
    ) -> None:
        parts = urlsplit(issuer)
        self._passkeys, self._challenges, self._rp_name = passkeys, challenges, rp_name
        self._rp_id = parts.hostname or ""
        self._origin = f"{parts.scheme}://{parts.netloc}"

    async def registration_options(self, user: User, context: str) -> str:
        existing = await self._passkeys.list_for_user(user.id)
        if len(existing) >= MAX_PASSKEYS:
            raise ValueError("too many passkeys")
        options = generate_registration_options(
            rp_id=self._rp_id,
            rp_name=self._rp_name,
            user_id=user.id.bytes,
            user_name=user.email,
            user_display_name=user.display_name or user.email,
            exclude_credentials=[
                PublicKeyCredentialDescriptor(id=p.credential_id) for p in existing
            ],
            authenticator_selection=AuthenticatorSelectionCriteria(
                user_verification=UserVerificationRequirement.REQUIRED,
                resident_key=ResidentKeyRequirement.PREFERRED,  # discoverable: no allow list needed
            ),
        )
        await self._challenges.put(_key("reg", context), options.challenge, CHALLENGE_TTL)
        return options_to_json(options)

    async def register(
        self, user: User, context: str, credential: dict[str, Any], name: str
    ) -> bool:
        challenge = await self._challenges.pop(_key("reg", context))
        if challenge is None:
            return False
        try:
            verified = verify_registration_response(
                credential=credential,
                expected_challenge=challenge,
                expected_rp_id=self._rp_id,
                expected_origin=self._origin,
                require_user_verification=True,
            )
        except (WebAuthnException, ValueError, KeyError):
            return False
        transports = [str(t) for t in (credential.get("response", {}).get("transports") or [])]
        await self._passkeys.add(
            user.id,
            verified.credential_id,
            verified.credential_public_key,
            verified.sign_count,
            transports,
            name.strip() or "Passkey",
        )
        return True

    async def authentication_options(self, user_id: uuid.UUID | None, context: str) -> str:
        """Second factor (user known from the password step): list that user's credentials.
        Primary sign-in: an empty list for everyone, so the answer never says who has passkeys."""
        known = await self._passkeys.list_for_user(user_id) if user_id else []
        options = generate_authentication_options(
            rp_id=self._rp_id,
            allow_credentials=[PublicKeyCredentialDescriptor(id=p.credential_id) for p in known],
            user_verification=UserVerificationRequirement.REQUIRED,
        )
        await self._challenges.put(_key("auth", context), options.challenge, CHALLENGE_TTL)
        return options_to_json(options)

    async def authenticate(
        self, user_id: uuid.UUID, context: str, credential: dict[str, Any]
    ) -> bool:
        challenge = await self._challenges.pop(_key("auth", context))
        if challenge is None:
            return False
        try:
            passkey = await self._passkeys.get_by_credential_id(
                user_id, base64url_to_bytes(str(credential["id"]))
            )
            if passkey is None:
                return False
            verified = verify_authentication_response(
                credential=credential,
                expected_challenge=challenge,
                expected_rp_id=self._rp_id,
                expected_origin=self._origin,
                credential_public_key=passkey.public_key,
                credential_current_sign_count=passkey.sign_count,
                require_user_verification=True,
            )
        except (WebAuthnException, ValueError, KeyError):
            return False
        await self._passkeys.touch(passkey.id, verified.new_sign_count, datetime.now(UTC))
        return True


def parse_credential(raw: bytes) -> dict[str, Any] | None:
    try:
        parsed = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return None
    return parsed if isinstance(parsed, dict) else None

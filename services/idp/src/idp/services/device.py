"""Device Authorization Grant (RFC 8628, spec §10.4)."""

import secrets
from datetime import UTC, datetime, timedelta

from idp.domain.entities import GRANT_DEVICE_CODE, Client, DeviceAuthorization
from idp.domain.errors import InvalidRequest, InvalidScope, InvalidTarget, UnauthorizedClient
from idp.infra.db.repos_flows import DeviceCodeRepository
from idp.infra.db.repositories import ResourceRepository
from idp.services.oidc import OIDC_RESOURCE, OIDC_SCOPES

USER_CODE_ALPHABET = "BCDFGHJKLMNPQRSTVWXZ"  # no vowels or look-alikes: nothing to misread
USER_CODE_LENGTH = 8
DEVICE_CODE_BYTES = 32
DEVICE_TTL = timedelta(minutes=10)
POLL_INTERVAL = 5
MAX_COLLISION_RETRIES = 5


def normalise_user_code(raw: str) -> str:
    return "".join(c for c in raw.upper() if c in USER_CODE_ALPHABET)[:USER_CODE_LENGTH]


def format_user_code(code: str) -> str:
    return f"{code[:4]}-{code[4:]}"


class DeviceService:
    def __init__(
        self,
        devices: DeviceCodeRepository,
        resources: ResourceRepository,
        issuer: str,
    ) -> None:
        self._devices, self._resources, self._issuer = devices, resources, issuer

    async def start(
        self, client: Client, scope: str | None, resource_id: str | None
    ) -> dict[str, object]:
        if GRANT_DEVICE_CODE not in client.grant_types:
            raise UnauthorizedClient("Client may not use the device grant")
        scopes = sorted(set((scope or "").split()))
        if not scopes or not set(scopes) <= client.allowed_scopes:
            raise InvalidScope("Requested scope is not allowed for this client")
        api_scopes = set(scopes) - OIDC_SCOPES
        identifier = resource_id or ("" if api_scopes else OIDC_RESOURCE)
        resource = await self._resources.get_by_identifier(identifier)
        if resource is None:
            raise InvalidTarget("A known resource is required")
        if not api_scopes <= resource.scopes:
            raise InvalidScope("Scopes must all belong to the requested resource")
        now = datetime.now(UTC)
        device_code = secrets.token_urlsafe(DEVICE_CODE_BYTES)
        for _ in range(MAX_COLLISION_RETRIES):
            user_code = "".join(secrets.choice(USER_CODE_ALPHABET) for _ in range(USER_CODE_LENGTH))
            created = await self._devices.create(
                device_code,
                user_code,
                client.client_id,
                scopes,
                resource.identifier,
                POLL_INTERVAL,
                now + DEVICE_TTL,
            )
            if created:
                shown = format_user_code(user_code)
                uri = f"{self._issuer}/device"
                return {
                    "device_code": device_code,
                    "user_code": shown,
                    "verification_uri": uri,
                    "verification_uri_complete": f"{uri}?user_code={shown}",
                    "expires_in": int(DEVICE_TTL.total_seconds()),
                    "interval": POLL_INTERVAL,
                }
        raise InvalidRequest("Could not allocate a code, try again")

    async def pending(self, raw_user_code: str) -> DeviceAuthorization | None:
        return await self._devices.by_user_code(
            normalise_user_code(raw_user_code), datetime.now(UTC)
        )

from dataclasses import dataclass
from datetime import datetime
from typing import Any
from uuid import UUID

DEFAULT_TENANT = "default"
ACR_PWD = "urn:idp:acr:pwd"  # noqa: S105  # nosec B105 - ACR name, not a secret
ACR_MFA = "urn:idp:acr:mfa"
CLIENT_STATUS_ACTIVE = "active"
GRANT_CLIENT_CREDENTIALS = "client_credentials"
AUTH_BASIC = "client_secret_basic"
AUTH_PRIVATE_KEY_JWT = "private_key_jwt"
AUTH_NONE = "none"
AUTH_TLS = "tls_client_auth"  # RFC 8705, pinned certificate thumbprints
GRANT_AUTHORIZATION_CODE = "authorization_code"
GRANT_TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"  # noqa: S105  # nosec B105
GRANT_DEVICE_CODE = "urn:ietf:params:oauth:grant-type:device_code"
GRANT_REFRESH_TOKEN = "refresh_token"  # noqa: S105  # nosec B105 - grant name, not a secret


@dataclass(frozen=True)
class ClientSecret:
    secret_hash: str
    expires_at: datetime | None
    revoked_at: datetime | None

    def is_usable(self, now: datetime) -> bool:
        return self.revoked_at is None and (self.expires_at is None or self.expires_at > now)


@dataclass(frozen=True)
class Client:
    id: UUID
    client_id: str
    name: str
    client_type: str
    auth_method: str
    status: str
    grant_types: frozenset[str]
    allowed_scopes: frozenset[str]
    secrets: tuple[ClientSecret, ...]
    jwks: dict[str, Any] | None
    redirect_uris: frozenset[str] = frozenset()
    first_party: bool = False
    logo_uri: str | None = None
    homepage_uri: str | None = None
    tos_uri: str | None = None
    policy_uri: str | None = None
    brand_color: str | None = None
    initiate_login_uri: str | None = None
    post_logout_redirect_uris: frozenset[str] = frozenset()
    backchannel_logout_uri: str | None = None
    require_dpop: bool = False
    require_par: bool = False
    serves: frozenset[str] = frozenset()
    mtls_thumbprints: frozenset[str] = frozenset()
    tenant_id: str = DEFAULT_TENANT
    require_signed_request: bool = False
    security_profile: str | None = None

    @property
    def is_active(self) -> bool:
        return self.status == CLIENT_STATUS_ACTIVE

    @property
    def is_public(self) -> bool:
        return self.client_type == "public"


@dataclass(frozen=True)
class Resource:
    identifier: str
    access_token_ttl: int | None
    scopes: frozenset[str]
    sensitive_scopes: frozenset[str] = frozenset()  # need an MFA sign-in (spec §11.5)


@dataclass(frozen=True)
class User:
    id: UUID
    email: str
    display_name: str
    password_hash: str | None
    status: str
    email_verified: bool = False
    failed_login_count: int = 0
    locked_until: datetime | None = None
    tenant_id: str = DEFAULT_TENANT

    @property
    def is_active(self) -> bool:
        return self.status == "active"


@dataclass(frozen=True)
class SsoSession:
    id: str
    user_id: UUID
    auth_time: datetime
    amr: tuple[str, ...]
    acr: str


@dataclass(frozen=True)
class PendingAuthorization:
    client_id: str
    params: dict[str, Any]
    login_email: str | None


@dataclass(frozen=True)
class IssuedCode:
    client_id: str
    user_id: UUID
    session_id: str
    redirect_uri: str
    scopes: tuple[str, ...]
    resource: str
    code_challenge: str
    nonce: str | None
    auth_time: datetime
    expires_at: datetime
    family_id: str = ""
    acr: str = ACR_PWD
    amr: tuple[str, ...] = ("pwd",)
    dpop_jkt: str | None = None
    authorization_details: tuple[dict[str, Any], ...] | None = None


@dataclass(frozen=True)
class RefreshGrant:
    id: UUID
    family_id: str
    user_id: UUID
    client_id: str
    session_id: str
    scopes: tuple[str, ...]
    resource: str
    auth_time: datetime
    expires_at: datetime
    idle_expires_at: datetime
    used_at: datetime | None
    revoked_at: datetime | None
    acr: str = ACR_PWD
    amr: tuple[str, ...] = ("pwd",)
    dpop_jkt: str | None = None
    authorization_details: tuple[dict[str, Any], ...] | None = None


@dataclass(frozen=True)
class SessionInfo:
    id: str
    user_id: UUID
    ip: str | None
    user_agent: str | None
    created_at: datetime
    last_seen_at: datetime
    acr: str
    amr: tuple[str, ...]


@dataclass(frozen=True)
class GrantedApp:
    client_pk: UUID
    client_id: str
    name: str
    scopes: tuple[str, ...]
    granted_at: datetime


@dataclass(frozen=True)
class ExchangePolicyRule:
    actor_client_id: str
    allowed_audience: str
    allowed_scopes: frozenset[str]
    requires_subject_scopes: frozenset[str] = frozenset()


@dataclass(frozen=True)
class DeviceAuthorization:
    client_id: str
    user_code: str
    scopes: tuple[str, ...]
    resource: str
    status: str
    user_id: UUID | None
    session_id: str | None
    auth_time: datetime | None
    acr: str
    amr: tuple[str, ...]
    interval: int
    expires_at: datetime
    last_polled_at: datetime | None
    consumed_at: datetime | None

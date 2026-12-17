from functools import lru_cache
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from idp.infra.crypto.keystore import parse_master_key

MAX_ACCESS_TOKEN_TTL = 900  # RFC 9068 profile cap from the spec (§8.1)
LOCAL_HOSTS = ("localhost", "127.0.0.1", "[::1]")
LOCAL_SUFFIXES = (".localhost", ".test")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="IDP_", env_file=".env", extra="ignore")

    issuer: str = "http://localhost:8000"
    log_level: str = "INFO"
    # Postgres in compose; "sqlite+aiosqlite:///./lite.db" is the fast "lite" mode.
    database_url: str = "postgresql+asyncpg://idp:idp@postgres:5432/idp"
    # Empty means in-memory replay protection (lite mode, single process only).
    redis_url: str = ""
    master_key: SecretStr = Field(description="base64 of 32 random bytes; encrypts signing keys")
    access_token_ttl: int = Field(default=300, gt=0, le=MAX_ACCESS_TOKEN_TTL)
    session_lifetime: int = Field(default=8 * 3600, gt=0)  # seconds, absolute (spec §12.1)
    session_idle: int = Field(default=30 * 60, gt=0)  # seconds
    auth_request_ttl: int = Field(default=600, gt=0)  # a pending /authorize waits this long
    code_ttl: int = Field(default=60, gt=0, le=60)  # spec §8.4: <= 60 s
    refresh_ttl: int = Field(default=30 * 86400, gt=0)  # absolute, per family (spec §8.3)
    refresh_idle: int = Field(default=7 * 86400, gt=0)
    refresh_public_ttl: int = Field(default=86400, gt=0)  # shorter for public clients (spec §8.3)
    cleanup_interval: int = Field(default=300, ge=0)  # seconds; 0 disables the cleanup job
    smtp_host: str = ""  # empty: mail goes to the log (lite/dev only)
    smtp_port: int = 1025  # Mailpit
    smtp_from: str = "no-reply@idp.localhost"
    webauthn_rp_name: str = "IdP"
    metrics_token: SecretStr = SecretStr("")  # empty: /metrics is disabled
    otel_endpoint: str = ""  # e.g. http://jaeger:4318/v1/traces; empty: tracing off
    # mTLS (RFC 8705): the header a trusted TLS-terminating proxy puts the client certificate in,
    # and the proxy addresses allowed to set it. Empty header: mTLS is off.
    mtls_cert_header: str = ""
    mtls_proxy_ips: str = ""
    # RFC 9396 authorization_details types accepted (comma separated). Empty: RAR is off.
    rar_types: str = ""
    webhook_interval: int = Field(default=10, ge=0)  # seconds between deliveries; 0 disables
    risk_block_score: int = Field(default=60, ge=0)  # 0 turns risk blocking off
    # Upstream OpenID provider for "Continue with ..." (empty issuer: off)
    upstream_issuer: str = ""
    upstream_client_id: str = ""
    upstream_client_secret: SecretStr = SecretStr("")
    upstream_name: str = "your other account"
    keystore: str = "local"  # local: keys encrypted under the master key | vault: Vault Transit
    vault_addr: str = ""
    vault_token: SecretStr = SecretStr("")
    vault_key: str = "idp-signing"  # an ecdsa-p256 transit key
    # Internal networks the IdP may call for back-channel logout and webhooks, e.g. the cluster
    # or compose network of your apps. Empty: only public addresses (SSRF protection).
    egress_allowed_networks: str = ""
    passkey_prompt: bool = False  # offer a skippable passkey set-up after a password sign-in
    admin_host: str = ""  # when set, /panel and /admin answer only on this Host
    admin_allowed_ips: str = ""  # comma separated CIDRs allowed to reach the admin plane
    login_rate_limit_per_minute: int = Field(default=5, gt=0)  # email + IP (§13.5)
    token_rate_limit_per_client: int = Field(default=60, gt=0)  # per minute, IP + client (§13.5)
    token_rate_limit_per_ip: int = Field(default=300, gt=0)  # per minute, any client

    @field_validator("issuer")
    @classmethod
    def _issuer_is_https_or_local(cls, value: str) -> str:
        parts = urlsplit(value)
        host = parts.hostname or ""
        local = host in LOCAL_HOSTS or host.endswith(LOCAL_SUFFIXES)
        if parts.scheme != "https" and not (parts.scheme == "http" and local):
            raise ValueError("issuer must be https (http only for localhost and *.test)")
        if parts.query or parts.fragment or not host:
            raise ValueError("issuer must not contain a query or fragment")
        return value.rstrip("/")  # `iss` is compared as a string, so normalise once

    @field_validator("master_key")
    @classmethod
    def _master_key_is_valid(cls, value: SecretStr) -> SecretStr:
        parse_master_key(value.get_secret_value())
        return value

    @model_validator(mode="after")
    def _vault_keystore_needs_vault(self) -> "Settings":
        if self.keystore not in ("local", "vault"):
            raise ValueError("IDP_KEYSTORE must be local or vault")
        if self.keystore == "vault" and not (
            self.vault_addr and self.vault_token.get_secret_value()
        ):
            raise ValueError("IDP_KEYSTORE=vault needs IDP_VAULT_ADDR and IDP_VAULT_TOKEN")
        return self

    @model_validator(mode="after")
    def _mtls_header_needs_trusted_proxies(self) -> "Settings":
        if self.mtls_cert_header and not self.mtls_proxy_ips:
            raise ValueError(
                "IDP_MTLS_CERT_HEADER requires IDP_MTLS_PROXY_IPS (spoofable otherwise)"
            )
        return self

    @model_validator(mode="after")
    def _admin_plane_needs_an_allowlist(self) -> "Settings":
        if self.admin_host and not self.admin_allowed_ips:
            # the Host header alone is attacker-controlled: it is not an access control
            raise ValueError("IDP_ADMIN_HOST requires IDP_ADMIN_ALLOWED_IPS")
        return self

    @model_validator(mode="after")
    def _redis_required_outside_lite(self) -> "Settings":
        if not self.is_lite and not self.redis_url:
            raise ValueError("IDP_REDIS_URL is required unless running in lite (SQLite) mode")
        return self

    @property
    def master_key_bytes(self) -> bytes:
        return parse_master_key(self.master_key.get_secret_value())

    @property
    def is_https(self) -> bool:
        return self.issuer.startswith("https://")

    @property
    def authorization_endpoint_url(self) -> str:
        return f"{self.issuer}/authorize"

    @property
    def is_lite(self) -> bool:
        return self.database_url.startswith("sqlite")

    @property
    def token_endpoint_url(self) -> str:
        return f"{self.issuer.rstrip('/')}/token"


@lru_cache
def get_settings() -> "Settings":
    return Settings()  # type: ignore[call-arg]  # master_key comes from the environment

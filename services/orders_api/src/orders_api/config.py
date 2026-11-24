from typing import Literal

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="ORDERS_", env_file=".env", extra="ignore")

    issuer: str = "http://localhost:8000"
    jwks_url: str = "http://idp:8000/jwks.json"
    audience: str = "orders-api"
    # Revocation mode (spec §12.3.1): none = stateless, denylist = Redis, introspect = ask the IdP.
    # Public URL clients call (scheme + host). DPoP binds proofs to it; set it behind a proxy.
    mtls_cert_header: str = ""  # header a trusted proxy sets with the client certificate (RFC 8705)
    public_url: str = ""
    # Delegation (spec §10.5): empty client_id turns notifications off.
    client_id: str = ""
    client_secret: str = ""
    token_url: str = "http://idp:8000/token"  # noqa: S105 - an endpoint URL
    notify_url: str = "http://notify-api:8002"
    revocation: Literal["none", "denylist", "introspect"] = "none"
    redis_url: str = ""
    introspect_url: str = "http://idp:8000/introspect"
    introspect_client_id: str = ""
    introspect_client_secret: str = ""

    @field_validator("issuer")
    @classmethod
    def _normalise_issuer(cls, value: str) -> str:
        return value.rstrip("/")  # must match the IdP's normalised `iss` exactly

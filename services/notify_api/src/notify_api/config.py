from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="NOTIFY_", env_file=".env", extra="ignore")

    issuer: str = "http://localhost:8000"
    jwks_url: str = "http://idp:8000/jwks.json"
    audience: str = "notify-api"
    mtls_cert_header: str = ""  # header a trusted proxy sets with the client certificate (RFC 8705)
    public_url: str = ""  # set behind a proxy: DPoP proofs are bound to the public URL

    @field_validator("issuer")
    @classmethod
    def _normalise_issuer(cls, value: str) -> str:
        return value.rstrip("/")

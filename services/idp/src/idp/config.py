from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="IDP_", env_file=".env", extra="ignore")

    issuer: str = "https://idp.localhost"
    log_level: str = "INFO"
    database_url: str = "postgresql+asyncpg://idp:idp@postgres:5432/idp"
    redis_url: str = "redis://redis:6379/0"


@lru_cache
def get_settings() -> Settings:
    return Settings()

import base64
import os

import pytest
from idp.config import Settings
from pydantic import ValidationError

KEY = base64.b64encode(os.urandom(32)).decode()
LITE = "sqlite+aiosqlite:///./t.db"  # Postgres settings additionally need a Redis URL


def test_settings_read_env_prefix(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("IDP_ISSUER", "https://example.test")
    monkeypatch.setenv("IDP_MASTER_KEY", KEY)
    monkeypatch.setenv("IDP_DATABASE_URL", LITE)

    assert Settings(_env_file=None).issuer == "https://example.test"  # type: ignore[call-arg]


def test_missing_master_key_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("IDP_MASTER_KEY", raising=False)

    with pytest.raises(ValidationError):
        Settings(_env_file=None)  # type: ignore[call-arg]


def test_short_master_key_is_rejected() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, master_key=base64.b64encode(b"short").decode())  # type: ignore[call-arg,arg-type]


def test_access_token_ttl_is_capped() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, master_key=KEY, access_token_ttl=901)  # type: ignore[call-arg,arg-type]


@pytest.mark.parametrize(
    "issuer",
    ["http://idp.example.com", "ftp://x.test", "https://idp.example.com/?a=1", "idp.example.com"],
)
def test_insecure_or_malformed_issuer_is_rejected(issuer: str) -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, master_key=KEY, issuer=issuer)  # type: ignore[call-arg,arg-type]


def test_issuer_is_https_or_local_and_normalised() -> None:
    def make(issuer: str) -> str:
        return Settings(_env_file=None, master_key=KEY, issuer=issuer, database_url=LITE).issuer  # type: ignore[call-arg,arg-type]

    assert make("https://idp.example.com/") == "https://idp.example.com"
    assert make("http://localhost:8000") == "http://localhost:8000"
    assert make("http://idp.test") == "http://idp.test"


def test_postgres_without_redis_refuses_to_start() -> None:
    with pytest.raises(ValidationError, match="IDP_REDIS_URL"):
        Settings(  # type: ignore[call-arg]
            _env_file=None,
            master_key=KEY,  # type: ignore[arg-type]
            database_url="postgresql+asyncpg://u:p@db/idp",
            redis_url="",
        )

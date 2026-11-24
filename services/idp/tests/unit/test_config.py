import pytest
from idp.config import Settings


def test_settings_read_env_prefix(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("IDP_ISSUER", "https://example.test")

    assert Settings().issuer == "https://example.test"

import base64
import os
from collections.abc import AsyncIterator
from pathlib import Path

import httpx
import pytest
from asgi_lifespan import LifespanManager
from fastapi import FastAPI
from idp.config import Settings
from idp.main import create_app

ISSUER = "http://idp.test"


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        issuer=ISSUER,
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'idp.db'}",
        master_key=base64.b64encode(os.urandom(32)).decode(),  # type: ignore[arg-type]
        redis_url="",
    )


@pytest.fixture
async def idp_app(settings: Settings) -> AsyncIterator[FastAPI]:
    app = create_app(settings)
    async with LifespanManager(app):
        yield app


@pytest.fixture
async def idp(idp_app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    transport = httpx.ASGITransport(app=idp_app)
    async with httpx.AsyncClient(transport=transport, base_url=ISSUER) as client:
        yield client

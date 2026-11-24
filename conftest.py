import asyncio
import base64
import os
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import httpx
import pytest
from alembic import command
from alembic.config import Config
from asgi_lifespan import LifespanManager
from fastapi import FastAPI
from idp.config import Settings
from idp.infra.db import models
from idp.main import create_app
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

ISSUER = "http://idp.test"
ALEMBIC_INI = Path(__file__).resolve().parent / "services/idp/alembic.ini"
# `IDP_TEST_BACKEND=postgres` runs the WHOLE suite on real Postgres 16 + Redis 7 (Alembic-built
# schema) instead of SQLite lite mode: `make test-pg-all`.
POSTGRES = os.environ.get("IDP_TEST_BACKEND") == "postgres"


@pytest.fixture(scope="session")
def postgres_url() -> Iterator[str]:
    from testcontainers.postgres import PostgresContainer  # noqa: PLC0415

    with PostgresContainer("postgres:16-alpine", driver="asyncpg") as pg:
        url = pg.get_connection_url()
        config = Config(str(ALEMBIC_INI))
        config.set_main_option("script_location", str(ALEMBIC_INI.parent / "alembic"))
        previous = os.environ.get("IDP_DATABASE_URL")
        os.environ["IDP_DATABASE_URL"] = url  # alembic/env.py reads it
        command.upgrade(config, "head")
        yield url
        if previous is None:
            os.environ.pop("IDP_DATABASE_URL", None)
        else:
            os.environ["IDP_DATABASE_URL"] = previous


@pytest.fixture(scope="session")
def redis_url() -> Iterator[str]:
    from testcontainers.redis import RedisContainer  # noqa: PLC0415

    with RedisContainer("redis:7-alpine") as redis:
        yield f"redis://{redis.get_container_host_ip()}:{redis.get_exposed_port(6379)}/0"


def _flush_redis(url: str) -> None:
    import redis as redis_lib  # noqa: PLC0415

    client = redis_lib.Redis.from_url(url)
    client.flushall()
    client.close()


def _truncate_everything(url: str) -> None:
    tables = ", ".join(t.name for t in models.Base.metadata.sorted_tables)

    async def run() -> None:
        engine = create_async_engine(url)
        async with engine.begin() as conn:
            await conn.execute(text(f"TRUNCATE {tables} RESTART IDENTITY CASCADE"))
        await engine.dispose()

    asyncio.run(run())


@pytest.fixture
def settings(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[Settings]:
    master = SecretStr(base64.b64encode(os.urandom(32)).decode())
    if not (POSTGRES or request.node.get_closest_marker("integration")):
        yield Settings(
            _env_file=None,  # type: ignore[call-arg]
            issuer=ISSUER,
            database_url=f"sqlite+aiosqlite:///{tmp_path / 'idp.db'}",
            master_key=master,
            redis_url="",
        )
        return
    url = request.getfixturevalue("postgres_url")
    redis = request.getfixturevalue("redis_url")
    _flush_redis(redis)  # rate-limit counters and replay keys must not leak between tests
    yield Settings(
        _env_file=None,  # type: ignore[call-arg]
        issuer=ISSUER,
        database_url=url,
        master_key=master,
        redis_url=redis,
    )
    _truncate_everything(url)
    _flush_redis(redis)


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

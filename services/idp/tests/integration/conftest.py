"""Integration tests run against real Postgres 16 (testcontainers) with Alembic-applied schema."""

import asyncio
import base64
import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from idp.config import Settings
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine
from testcontainers.postgres import PostgresContainer
from testcontainers.redis import RedisContainer

ALEMBIC_INI = Path(__file__).resolve().parents[2] / "alembic.ini"
TABLES = "client_scopes, client_secrets, clients, scopes, resources, signing_keys, users"


@pytest.fixture(scope="session")
def postgres_url() -> Iterator[str]:
    with PostgresContainer("postgres:16-alpine", driver="asyncpg") as pg:
        url = pg.get_connection_url()
        previous = os.environ.get("IDP_DATABASE_URL")
        os.environ["IDP_DATABASE_URL"] = url
        config = Config(str(ALEMBIC_INI))
        config.set_main_option("script_location", str(ALEMBIC_INI.parent / "alembic"))
        command.upgrade(config, "head")
        yield url
        if previous is None:
            os.environ.pop("IDP_DATABASE_URL", None)
        else:
            os.environ["IDP_DATABASE_URL"] = previous


@pytest.fixture(scope="session")
def redis_url() -> Iterator[str]:
    with RedisContainer("redis:7-alpine") as redis:
        yield f"redis://{redis.get_container_host_ip()}:{redis.get_exposed_port(6379)}/0"


@pytest.fixture
def settings(postgres_url: str, redis_url: str) -> Iterator[Settings]:
    """Overrides the root `settings` fixture so `idp_app` and `idp` use Postgres."""
    yield Settings(
        _env_file=None,  # type: ignore[call-arg]
        issuer="http://idp.test",
        database_url=postgres_url,
        master_key=base64.b64encode(os.urandom(32)).decode(),  # type: ignore[arg-type]
        redis_url=redis_url,
    )
    _truncate(postgres_url)


def _truncate(url: str) -> None:
    async def run() -> None:
        engine = create_async_engine(url)
        async with engine.begin() as conn:
            await conn.execute(text(f"TRUNCATE {TABLES} CASCADE"))
        await engine.dispose()

    asyncio.run(run())

"""The dev seed must leave the demo web clients able to ask for the OIDC scopes."""

import importlib.util
from pathlib import Path

import pytest
from idp.infra.db import models
from idp.infra.db.session import create_engine, create_sessionmaker
from sqlalchemy import select

SEED = Path(__file__).resolve().parents[4] / "deploy" / "scripts" / "seed.py"


async def test_seeded_web_clients_are_granted_openid_profile_and_email(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    url = f"sqlite+aiosqlite:///{tmp_path / 'seed.db'}"
    monkeypatch.setenv("IDP_DATABASE_URL", url)
    monkeypatch.chdir(tmp_path)  # the seed writes .dev/ next to the working directory
    spec = importlib.util.spec_from_file_location("seed_script", SEED)
    assert spec is not None and spec.loader is not None
    seed = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(seed)

    await seed.main()

    engine = create_engine(url)
    async with create_sessionmaker(engine)() as session:
        rows = await session.execute(
            select(models.Client.client_id, models.Scope.name)
            .join(models.ClientScope, models.ClientScope.client_pk == models.Client.id)
            .join(models.Scope, models.Scope.id == models.ClientScope.scope_id)
        )
        granted: dict[str, set[str]] = {}
        for client_id, scope in rows:
            granted.setdefault(client_id, set()).add(scope)
    await engine.dispose()

    assert {"openid", "profile", "email"} <= granted["demo-web"]
    assert {"openid", "profile"} <= granted["partner-app"]

"""The Vault keystore against a REAL Vault (dev server in a container), not a mock."""

import base64
import os
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
from asgi_lifespan import LifespanManager
from idp.bootstrap import add_client, add_resource
from idp.config import Settings
from idp.main import create_app
from joserfc import jwt
from joserfc.jwk import KeySet
from pydantic import SecretStr
from sqlalchemy import select
from testcontainers.core.container import DockerContainer
from testcontainers.core.waiting_utils import wait_for_logs

pytestmark = pytest.mark.integration
ROOT_TOKEN = "root-test-token"  # noqa: S105


@pytest.fixture(scope="module")
def vault_addr() -> Iterator[str]:
    container = (
        DockerContainer("hashicorp/vault:1.18")
        .with_env("VAULT_DEV_ROOT_TOKEN_ID", ROOT_TOKEN)
        .with_env("VAULT_DEV_LISTEN_ADDRESS", "0.0.0.0:8200")
        .with_exposed_ports(8200)
        .with_kwargs(cap_add=["IPC_LOCK"])
    )
    with container:
        wait_for_logs(container, "Vault server started", timeout=60)
        addr = f"http://{container.get_container_host_ip()}:{container.get_exposed_port(8200)}"
        headers = {"X-Vault-Token": ROOT_TOKEN}
        httpx.post(
            f"{addr}/v1/sys/mounts/transit", headers=headers, json={"type": "transit"}
        ).raise_for_status()
        httpx.post(
            f"{addr}/v1/transit/keys/idp-signing", headers=headers, json={"type": "ecdsa-p256"}
        ).raise_for_status()
        yield addr


async def test_tokens_are_signed_inside_a_real_vault_and_rotation_works(
    vault_addr: str, tmp_path: Path
) -> None:
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        issuer="http://idp.test",
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'v.db'}",
        master_key=SecretStr(base64.b64encode(os.urandom(32)).decode()),
        redis_url="",
        keystore="vault",
        vault_addr=vault_addr,
        vault_token=SecretStr(ROOT_TOKEN),
        vault_key="idp-signing",
    )
    app = create_app(settings)
    async with LifespanManager(app):
        async with app.state.sessionmaker() as db, db.begin():
            await add_resource(db, "orders-api", ["orders:read"])
            await add_client(db, "svc", ["orders:read"], secret="s3")
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://idp.test")
        form = {"grant_type": "client_credentials", "resource": "orders-api"}

        jwks = (await c.get("/jwks.json")).json()
        token = (await c.post("/token", auth=("svc", "s3"), data=form)).json()["access_token"]
        claims = jwt.decode(token, KeySet.import_key_set(jwks))  # verifies the REAL signature

        from idp.api.deps import key_service  # noqa: PLC0415
        from starlette.requests import Request  # noqa: PLC0415

        async with app.state.sessionmaker() as db, db.begin():
            rotated = await key_service(
                Request({"type": "http", "app": app, "headers": []}), db
            ).rotate()
        jwks2 = (await c.get("/jwks.json")).json()
        token2 = (await c.post("/token", auth=("svc", "s3"), data=form)).json()["access_token"]
        keys2 = KeySet.import_key_set(jwks2)

        assert [k["kid"] for k in jwks["keys"]] == ["vault-idp-signing-v1"] and claims.header[
            "kid"
        ] == "vault-idp-signing-v1"
        assert rotated.kid == "vault-idp-signing-v2" and len(jwks2["keys"]) == 2
        assert jwt.decode(token2, keys2).header["kid"] == "vault-idp-signing-v2" and jwt.decode(
            token, keys2
        )
        async with app.state.sessionmaker() as db:
            from idp.infra.db import models  # noqa: PLC0415

            rows = (await db.execute(select(models.SigningKeyRow))).scalars().all()
            assert rows and all(
                not r.private_key_enc for r in rows
            )  # nothing sensitive stored locally


async def test_a_wrong_vault_token_fails_closed(vault_addr: str, tmp_path: Path) -> None:
    from idp.infra.crypto.vault import VaultError, VaultTransit  # noqa: PLC0415

    with pytest.raises(VaultError):
        await VaultTransit(vault_addr, "not-the-token", "idp-signing").latest_version()
    with pytest.raises(VaultError):
        await VaultTransit(vault_addr, ROOT_TOKEN, "no-such-key").latest_version()

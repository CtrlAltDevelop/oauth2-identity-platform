"""Dev seed: resources, scopes and demo clients from spec §20.4 / §11.3. Dev only, idempotent.

Usage: IDP_DATABASE_URL=... python deploy/scripts/seed.py
Secrets are printed once, on creation. Never run this against production data.
"""

import asyncio
import json
import os
import secrets
from pathlib import Path

from idp.bootstrap import add_client, add_resource, add_user, ensure_oidc_resource
from idp.domain.entities import (
    AUTH_NONE,
    AUTH_PRIVATE_KEY_JWT,
    GRANT_AUTHORIZATION_CODE,
    GRANT_DEVICE_CODE,
    GRANT_REFRESH_TOKEN,
    GRANT_TOKEN_EXCHANGE,
    ExchangePolicyRule,
)
from idp.infra.db import models
from idp.infra.db.repos_flows import ExchangePolicyRepository
from idp.infra.db.session import create_all, create_engine, create_sessionmaker
from joserfc.jwk import ECKey
from sqlalchemy import select

RESOURCES = {
    "orders-api": ["orders:read", "orders:write"],
    "users-api": ["users:read", "users:write"],
    "notify-api": ["notify:send"],
    "idp-admin": [
        "idp:admin:read",
        "idp:admin:clients",
        "idp:admin:keys",
        "idp:admin:users",
        "idp:admin:approve",
    ],  # admin API audience (§31)
}
DEMO_WEB_URL = "http://localhost:3000"
PARTNER_URL = "http://localhost:3001"
# Back-channel logout is server to server: inside Docker the IdP reaches apps by service name.
DOCKER = os.environ.get("SEED_INTERNAL_URLS") == "docker"
WEB_INTERNAL = "http://demo-web:3000" if DOCKER else DEMO_WEB_URL
PARTNER_INTERNAL = "http://demo-partner:3000" if DOCKER else PARTNER_URL
USERS = ("alice@example.test", "bob@example.test")
DEV_DIR = Path(".dev")


async def main() -> None:
    url = os.environ.get("IDP_DATABASE_URL", "sqlite+aiosqlite:///./lite.db")
    engine = create_engine(url)
    if url.startswith("sqlite"):
        await create_all(engine)
    sessionmaker = create_sessionmaker(engine)
    async with sessionmaker() as session, session.begin():
        for identifier, scopes in RESOURCES.items():
            if await _exists(session, models.Resource.identifier, identifier):
                continue
            await add_resource(session, identifier, scopes)
        await ensure_oidc_resource(session)  # clients can only be granted scopes that exist yet
        await _seed_service_client(session)
        await _seed_admin_client(session)
        await _seed_web_clients(session)
        await _seed_users(session)
        await _seed_worker_client(session)
        await _seed_delegation(session)
        await _seed_cli_client(session)
    await engine.dispose()


async def _exists(session, column, value) -> bool:  # type: ignore[no-untyped-def]
    return (await session.execute(select(column).where(column == value))).first() is not None


async def _seed_service_client(session) -> None:  # type: ignore[no-untyped-def]
    if await _exists(session, models.Client.client_id, "demo-service"):
        return
    secret = os.environ.get("DEMO_SERVICE_SECRET") or secrets.token_urlsafe(32)
    await add_client(
        session,
        "demo-service",
        ["orders:read", "orders:write", "users:read"],
        secret=secret,
    )
    print(f"demo-service (client_secret_basic): secret = {secret}  (shown once)")  # noqa: T201


async def _seed_admin_client(session) -> None:  # type: ignore[no-untyped-def]
    if await _exists(session, models.Client.client_id, "admin-bootstrap"):
        return
    secret = os.environ.get("ADMIN_BOOTSTRAP_SECRET") or secrets.token_urlsafe(32)
    await add_client(
        session,
        "admin-bootstrap",
        ["idp:admin:read", "idp:admin:clients", "idp:admin:keys", "idp:admin:users"],
        secret=secret,
    )
    print(f"admin-bootstrap (admin API client): secret = {secret}  (shown once)")  # noqa: T201


async def _seed_web_clients(session) -> None:  # type: ignore[no-untyped-def]
    scopes = ["openid", "profile", "email", "orders:read", "orders:write"]
    code = (GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN)
    if not await _exists(session, models.Client.client_id, "demo-web"):
        await add_client(
            session,
            "demo-web",
            scopes,
            auth_method=AUTH_NONE,
            grant_types=code,
            redirect_uris=(f"{DEMO_WEB_URL}/callback",),
            first_party=True,
            name="Demo Web",
            initiate_login_uri=f"{DEMO_WEB_URL}/login",
            post_logout_redirect_uris=(f"{DEMO_WEB_URL}/",),
            backchannel_logout_uri=f"{WEB_INTERNAL}/backchannel-logout",
        )
    if not await _exists(session, models.Client.client_id, "partner-app"):
        await add_client(
            session,
            "partner-app",
            ["openid", "profile", "orders:read"],
            auth_method=AUTH_NONE,
            grant_types=code,
            redirect_uris=(f"{PARTNER_URL}/callback",),
            name="Partner App (third party)",
            post_logout_redirect_uris=(f"{PARTNER_URL}/",),
            backchannel_logout_uri=f"{PARTNER_INTERNAL}/backchannel-logout",
        )


async def _seed_delegation(session) -> None:  # type: ignore[no-untyped-def]
    """orders-api may trade a user's token for a notify-api token (spec §10.5)."""
    if not await _exists(session, models.Client.client_id, "orders-api-svc"):
        secret = os.environ.get("ORDERS_CLIENT_SECRET") or secrets.token_urlsafe(32)
        await add_client(
            session,
            "orders-api-svc",
            ["orders:read"],  # serves orders-api: lets it present users' orders tokens
            secret=secret,
            grant_types=(GRANT_TOKEN_EXCHANGE,),
            serves=("orders-api",),
        )
        print(f"orders-api-svc (token exchange): secret = {secret}  (shown once)")  # noqa: T201
    await ExchangePolicyRepository(session).add(
        ExchangePolicyRule(
            "orders-api-svc",
            "notify-api",
            frozenset({"notify:send"}),
            frozenset({"orders:write"}),  # only a token that may write orders can trigger a notice
        )
    )


async def _seed_cli_client(session) -> None:  # type: ignore[no-untyped-def]
    if await _exists(session, models.Client.client_id, "demo-cli"):
        return
    await add_client(
        session,
        "demo-cli",
        ["orders:read"],
        auth_method=AUTH_NONE,
        grant_types=(GRANT_DEVICE_CODE, GRANT_REFRESH_TOKEN),
        name="Demo CLI",
    )


async def _seed_users(session) -> None:  # type: ignore[no-untyped-def]
    for email in USERS:
        if await _exists(session, models.User.email, email):
            continue
        password = os.environ.get("SEED_USER_PASSWORD") or secrets.token_urlsafe(18)
        await add_user(session, email, password)
        print(f"user {email}: password = {password}  (shown once)")  # noqa: T201


async def _seed_worker_client(session) -> None:  # type: ignore[no-untyped-def]
    if await _exists(session, models.Client.client_id, "demo-worker"):
        return
    key = ECKey.generate_key("P-256", parameters={"kid": "demo-worker-key", "use": "sig"})
    await add_client(
        session,
        "demo-worker",
        ["users:read"],
        auth_method=AUTH_PRIVATE_KEY_JWT,
        jwks={"keys": [key.as_dict(private=False)]},
    )
    print(f"demo-worker (private_key_jwt): private key written to {_write_private_key(key)}")  # noqa: T201


def _write_private_key(key: ECKey) -> Path:
    DEV_DIR.mkdir(exist_ok=True)
    path = DEV_DIR / "demo-worker.private.jwk"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)  # never world-readable
    with os.fdopen(fd, "w") as handle:
        handle.write(json.dumps(key.as_dict(private=True)))
    return path


if __name__ == "__main__":
    asyncio.run(main())

"""Shared fixtures' data: a small world of resources, clients and a user, plus flow helpers."""

import asyncio
import base64
import hashlib
import secrets
import time
from dataclasses import dataclass
from typing import Any

import httpx
import idp_flow
from fastapi import FastAPI
from idp.bootstrap import add_client, add_resource, add_user
from idp.domain.entities import (
    AUTH_NONE,
    GRANT_AUTHORIZATION_CODE,
    GRANT_CLIENT_CREDENTIALS,
    GRANT_DEVICE_CODE,
    GRANT_REFRESH_TOKEN,
    GRANT_TOKEN_EXCHANGE,
    ExchangePolicyRule,
)
from idp.infra.db.repos_flows import ExchangePolicyRepository
from joserfc import jwt
from joserfc.jwk import ECKey

ISSUER = "http://idp.test"
REDIRECT = "http://app.test/cb"
EMAIL = "alice@example.test"
PASSWORD = "correct-horse-battery"
SECRET = "s3cret-value-for-tests"
EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"
DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"


@dataclass(frozen=True)
class World:
    app: FastAPI

    def http(self) -> httpx.AsyncClient:
        """A fresh browser: its own cookie jar."""
        return httpx.AsyncClient(transport=httpx.ASGITransport(app=self.app), base_url=ISSUER)


async def seed_world(app: FastAPI) -> None:
    code_grants = (GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN)
    async with app.state.sessionmaker() as db, db.begin():
        await add_resource(db, "orders-api", ["orders:read", "orders:write"])
        await add_resource(db, "notify-api", ["notify:send"])
        await add_resource(
            db, "idp-admin", ["idp:admin:read", "idp:admin:clients", "idp:admin:approve"]
        )
        await add_client(
            db, "web", ["openid", "profile", "email", "orders:read", "orders:write"],
            auth_method=AUTH_NONE, grant_types=code_grants, redirect_uris=(REDIRECT,),
            first_party=True, post_logout_redirect_uris=("http://app.test/",),
        )  # fmt: skip
        await add_client(db, "other", ["orders:read"], auth_method=AUTH_NONE,
                         grant_types=code_grants, redirect_uris=("http://other.test/cb",), first_party=True)  # fmt: skip
        await add_client(
            db, "partner", ["orders:read", "orders:write"], auth_method=AUTH_NONE,
            grant_types=code_grants, redirect_uris=("http://partner.test/cb",), first_party=False,
            name="Partner <b>App</b>", initiate_login_uri="http://partner.test/login",
        )  # fmt: skip
        await add_client(db, "svc", ["orders:read"], secret=SECRET,
                         grant_types=(GRANT_CLIENT_CREDENTIALS,))  # fmt: skip
        await add_client(db, "orders-svc", ["orders:read"], secret=SECRET,
                         grant_types=(GRANT_TOKEN_EXCHANGE,), serves=("orders-api",))  # fmt: skip
        await add_client(db, "cli", ["orders:read"], auth_method=AUTH_NONE,
                         grant_types=(GRANT_DEVICE_CODE, GRANT_REFRESH_TOKEN))  # fmt: skip
        await add_client(db, "adm", ["idp:admin:read", "idp:admin:clients"], secret=SECRET,
                         grant_types=(GRANT_CLIENT_CREDENTIALS,))  # fmt: skip
        await add_user(db, EMAIL, PASSWORD)
        await ExchangePolicyRepository(db).add(
            ExchangePolicyRule("orders-svc", "notify-api", frozenset({"notify:send"}))
        )


async def user_tokens(
    world: World,
    scope: str = "orders:read",
    client: str = "web",
    extra: dict[str, str] | None = None,
) -> tuple[httpx.AsyncClient, dict[str, Any]]:
    """Sign in through the real pages and trade the code. Returns the browser and the tokens."""
    browser = world.http()
    code, verifier = await idp_flow.authorization_code(
        browser, client, REDIRECT, scope, "orders-api", EMAIL, PASSWORD, extra
    )
    return browser, await idp_flow.exchange_code(browser, client, REDIRECT, code, verifier)


def basic(client_id: str, secret: str = SECRET) -> tuple[str, str]:
    return client_id, secret


def dpop_proof(
    key: ECKey, method: str, url: str, nonce: str | None = None, token: str | None = None
) -> str:
    claims: dict[str, Any] = {
        "jti": secrets.token_urlsafe(8), "htm": method, "htu": url, "iat": int(time.time()),
    }  # fmt: skip
    if nonce:
        claims["nonce"] = nonce
    if token:
        digest = hashlib.sha256(token.encode()).digest()
        claims["ath"] = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    header = {"typ": "dpop+jwt", "alg": "ES256", "jwk": key.as_dict(private=False)}
    return jwt.encode(header, claims, key, algorithms=["ES256"])


async def settle(app: FastAPI) -> None:
    await app.state.notifier.drain()
    await asyncio.sleep(0)


async def enrol_and_sign_in_with_mfa(
    world: "World", email: str, password: str = PASSWORD, admin: bool = False
) -> tuple[httpx.AsyncClient, str, list[str]]:
    """A browser whose session has `acr=mfa`: create the user, enrol TOTP, sign out everywhere,
    then sign in through a recovery code (a TOTP code would need the next 30 s step).
    Returns (browser, totp_secret, remaining recovery codes)."""
    import re  # noqa: PLC0415

    import pyotp  # noqa: PLC0415
    from idp.infra.db.repos_admin import RoleRepository  # noqa: PLC0415

    async with world.app.state.sessionmaker() as db, db.begin():
        user = await add_user(db, email, password)
        if admin:
            await RoleRepository(db).assign(user.id, "admin")
    b = world.http()

    async def sign_in() -> httpx.Response:
        await b.get("/account/login")
        return await b.post(
            "/account/login",
            data={"csrf_token": b.cookies.get("csrf"), "email": email, "password": password},
        )

    await sign_in()
    csrf = {"csrf_token": b.cookies.get("csrf")}
    page = await b.post("/account/totp/start", data=csrf)
    secret = re.search(r"<code>([A-Z2-7]+)</code>", page.text).group(1)  # type: ignore[union-attr]
    done = await b.post("/account/totp/confirm", data={**csrf, "code": pyotp.TOTP(secret).now()})
    codes = re.findall(r"<code>([0-9a-f-]{23})</code>", done.text)
    await b.post("/account/sessions/revoke-all", data=csrf)
    await sign_in()
    await b.post(
        "/login/mfa",
        data={"csrf_token": b.cookies.get("csrf"), "kind": "recovery", "code": codes.pop(0)},
    )
    return b, secret, codes

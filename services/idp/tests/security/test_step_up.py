"""Step-up authentication: acr_values and sensitive scopes (spec §10.8, §11.5, scenario D12)."""

import re

import httpx
import idp_flow
import pytest
from fastapi import FastAPI
from idp.infra.db import models
from joserfc import jwt
from joserfc.jwk import KeySet
from orders_api.config import Settings as OrdersSettings
from orders_api.main import create_app as create_orders
from sqlalchemy import update
from world import EMAIL, ISSUER, PASSWORD, REDIRECT, World, enrol_and_sign_in_with_mfa

PARAMS = {"response_type": "code", "client_id": "web", "redirect_uri": REDIRECT,
          "resource": "orders-api", "state": "abcdefgh12", "code_challenge_method": "S256"}  # fmt: skip


async def mark_sensitive(world: World, scope: str = "orders:write") -> None:
    async with world.app.state.sessionmaker() as db, db.begin():
        await db.execute(
            update(models.Scope).where(models.Scope.name == scope).values(is_sensitive=True)
        )


@pytest.fixture
async def orders(world: World) -> FastAPI:
    idp = world.http()

    async def jwks() -> dict[str, object]:
        return dict((await idp.get("/jwks.json")).json())

    return create_orders(OrdersSettings(issuer=ISSUER, jwks_url="x"), jwks_fetch=jwks)


async def start(browser: httpx.AsyncClient, scope: str, **extra: str) -> str:
    verifier, challenge = idp_flow.pkce_pair()
    await browser.get(
        "/authorize", params={**PARAMS, "scope": scope, "code_challenge": challenge, **extra}
    )
    return verifier


async def sign_in_page(browser: httpx.AsyncClient, password: str = PASSWORD) -> httpx.Response:
    await browser.get("/login")
    await browser.post("/login", data={"csrf_token": browser.cookies.get("csrf"), "email": EMAIL})
    return await browser.post(
        "/login/password", data={"csrf_token": browser.cookies.get("csrf"), "password": password}
    )


async def test_a_sensitive_scope_is_refused_to_a_user_without_a_second_factor(world: World) -> None:
    await mark_sensitive(world)
    browser = world.http()
    await start(browser, "orders:write")

    response = await sign_in_page(browser)

    assert "error=unmet_authentication_requirements" in response.text


async def test_acr_values_asks_for_the_same_level_on_any_scope(world: World) -> None:
    browser = world.http()
    await start(browser, "orders:read", acr_values="urn:idp:acr:mfa")

    response = await sign_in_page(browser)

    assert "unmet_authentication_requirements" in response.text


async def test_plain_scopes_do_not_need_a_second_factor(world: World) -> None:
    browser = world.http()
    await start(browser, "orders:read")

    assert "code=" in (await sign_in_page(browser)).text


async def test_a_user_with_a_second_factor_steps_up_and_gets_an_mfa_token(world: World) -> None:
    await mark_sensitive(world)
    mfa, _, codes = await enrol_and_sign_in_with_mfa(world, "mia@example.test")
    browser = world.http()
    verifier = await start(browser, "orders:write")
    await browser.get("/login")
    await browser.post(
        "/login", data={"csrf_token": browser.cookies.get("csrf"), "email": "mia@example.test"}
    )
    step = await browser.post(
        "/login/password", data={"csrf_token": browser.cookies.get("csrf"), "password": PASSWORD}
    )
    done = await browser.post(
        "/login/mfa",
        data={"csrf_token": browser.cookies.get("csrf"), "kind": "recovery", "code": codes[0]},
    )
    code = re.search(r"code=([^&\"]+)", done.text).group(1)  # type: ignore[union-attr]
    tokens = await idp_flow.exchange_code(browser, "web", REDIRECT, code, verifier)
    keys = KeySet.import_key_set((await browser.get("/jwks.json")).json())

    assert step.headers["location"] == "/login/mfa"
    assert jwt.decode(tokens["access_token"], keys).claims["acr"] == "urn:idp:acr:mfa"
    del mfa


async def test_resource_server_demands_step_up_for_a_password_level_token(
    world: World, orders: FastAPI
) -> None:
    mfa, _, codes = await enrol_and_sign_in_with_mfa(world, "mia@example.test")
    del mfa
    password_only = world.http()
    code, verifier = await idp_flow.authorization_code(
        password_only, "web", REDIRECT, "orders:write", "orders-api", EMAIL, PASSWORD
    )
    weak = (await idp_flow.exchange_code(password_only, "web", REDIRECT, code, verifier))[
        "access_token"
    ]
    strong_browser = world.http()
    verifier = await start(strong_browser, "orders:write")
    await strong_browser.get("/login")
    await strong_browser.post(
        "/login",
        data={"csrf_token": strong_browser.cookies.get("csrf"), "email": "mia@example.test"},
    )
    await strong_browser.post(
        "/login/password",
        data={"csrf_token": strong_browser.cookies.get("csrf"), "password": PASSWORD},
    )
    done = await strong_browser.post(
        "/login/mfa",
        data={
            "csrf_token": strong_browser.cookies.get("csrf"),
            "kind": "recovery",
            "code": codes[0],
        },
    )
    code = re.search(r"code=([^&\"]+)", done.text).group(1)  # type: ignore[union-attr]
    strong = (await idp_flow.exchange_code(strong_browser, "web", REDIRECT, code, verifier))[
        "access_token"
    ]
    api = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=orders), base_url="http://orders.test"
    )
    made = await api.post(
        "/orders",
        json={"item": "pen", "quantity": 1},
        headers={"Authorization": f"Bearer {strong}"},
    )
    order_id = made.json()["id"]

    refused = await api.delete(f"/orders/{order_id}", headers={"Authorization": f"Bearer {weak}"})
    allowed = await api.delete(f"/orders/{order_id}", headers={"Authorization": f"Bearer {strong}"})

    assert refused.status_code == 401
    assert 'error="insufficient_user_authentication"' in refused.headers["www-authenticate"]
    assert 'acr_values="urn:idp:acr:mfa"' in refused.headers["www-authenticate"]
    assert allowed.status_code == 204

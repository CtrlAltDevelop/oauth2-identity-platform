"""Phase 1 output: a service gets a token from the IdP and calls orders-api with it."""

import base64
from typing import Any

import httpx
from fastapi import FastAPI
from idp.bootstrap import add_client, add_resource
from orders_api.config import Settings as OrdersSettings
from orders_api.main import create_app as create_orders_app

SECRET = "e2e-secret"  # noqa: S105


async def test_client_credentials_token_is_accepted_by_orders_api(
    idp_app: FastAPI, idp: httpx.AsyncClient
) -> None:
    async with idp_app.state.sessionmaker() as session, session.begin():
        await add_resource(session, "orders-api", ["orders:read", "orders:write"])
        await add_resource(session, "users-api", ["users:read"])
        await add_client(
            session, "worker", ["orders:read", "orders:write", "users:read"], secret=SECRET
        )

    async def fetch_jwks() -> dict[str, Any]:
        return dict((await idp.get("/jwks.json")).json())

    orders = create_orders_app(
        OrdersSettings(issuer="http://idp.test", jwks_url="unused", audience="orders-api"),
        jwks_fetch=fetch_jwks,
    )
    basic = "Basic " + base64.b64encode(f"worker:{SECRET}".encode()).decode()
    token = (
        await idp.post(
            "/token",
            data={"grant_type": "client_credentials", "resource": "orders-api"},
            headers={"Authorization": basic},
        )
    ).json()["access_token"]
    other = (
        await idp.post(
            "/token",
            data={"grant_type": "client_credentials", "resource": "users-api"},
            headers={"Authorization": basic},
        )
    ).json()["access_token"]

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=orders), base_url="http://orders.test"
    ) as rs:
        created = await rs.post(
            "/orders",
            json={"item": "pen", "quantity": 3},
            headers={"Authorization": f"Bearer {token}"},
        )
        listed = await rs.get("/orders", headers={"Authorization": f"Bearer {token}"})
        wrong_service = await rs.get("/orders", headers={"Authorization": f"Bearer {other}"})

    assert created.status_code == 201
    assert [o["item"] for o in listed.json()] == ["pen"]
    assert wrong_service.status_code == 401  # users-api token is useless at orders-api

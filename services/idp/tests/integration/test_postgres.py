import base64

import httpx
import pytest
from fastapi import FastAPI
from idp.bootstrap import add_client, add_resource
from idp.infra.db import models
from joserfc import jwt
from joserfc.jwk import KeySet
from sqlalchemy.exc import IntegrityError

pytestmark = pytest.mark.integration
SECRET = "pg-secret"  # noqa: S105


async def test_client_credentials_flow_works_on_postgres(
    idp_app: FastAPI, idp: httpx.AsyncClient
) -> None:
    async with idp_app.state.sessionmaker() as session, session.begin():
        await add_resource(session, "orders-api", ["orders:read"])
        await add_client(session, "svc", ["orders:read"], secret=SECRET)
    basic = "Basic " + base64.b64encode(f"svc:{SECRET}".encode()).decode()

    response = await idp.post(
        "/token",
        data={"grant_type": "client_credentials", "resource": "orders-api"},
        headers={"Authorization": basic},
    )

    assert response.status_code == 200
    jwks = KeySet.import_key_set((await idp.get("/jwks.json")).json())
    claims = jwt.decode(response.json()["access_token"], jwks, algorithms=["ES256"]).claims
    assert claims["aud"] == "orders-api" and claims["scope"] == "orders:read"


async def test_client_id_is_unique(idp_app: FastAPI) -> None:
    with pytest.raises(IntegrityError):
        async with idp_app.state.sessionmaker() as session, session.begin():
            await add_client(session, "dup", [])
            await add_client(session, "dup", [])


async def test_public_client_must_use_auth_method_none(idp_app: FastAPI) -> None:
    with pytest.raises(IntegrityError):
        async with idp_app.state.sessionmaker() as session, session.begin():
            session.add(
                models.Client(
                    client_id="spa",
                    name="spa",
                    client_type="public",
                    token_endpoint_auth_method="client_secret_basic",
                    grant_types=[],
                )
            )


async def test_user_email_must_be_lowercase(idp_app: FastAPI) -> None:
    with pytest.raises(IntegrityError):
        async with idp_app.state.sessionmaker() as session, session.begin():
            session.add(models.User(email="Alice@Example.test"))


async def test_resource_ttl_must_be_positive(idp_app: FastAPI) -> None:
    with pytest.raises(IntegrityError):
        async with idp_app.state.sessionmaker() as session, session.begin():
            await add_resource(session, "bad-ttl", [], ttl=-5)

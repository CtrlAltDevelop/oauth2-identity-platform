import pytest
from fastapi import FastAPI
from idp.bootstrap import add_client, add_resource
from idp.domain.entities import AUTH_PRIVATE_KEY_JWT
from joserfc.jwk import ECKey
from support import SECRET, Seeded
from world import World, seed_world


@pytest.fixture
async def seeded(idp_app: FastAPI) -> Seeded:
    assertion_key = ECKey.generate_key("P-256", parameters={"kid": "client-key", "use": "sig"})
    async with idp_app.state.sessionmaker() as session, session.begin():
        await add_resource(session, "orders-api", ["orders:read", "orders:write"])
        await add_resource(session, "users-api", ["users:read"])
        await add_client(
            session, "svc", ["orders:read", "orders:write", "users:read"], secret=SECRET
        )
        await add_client(session, "reader", ["orders:read"], secret=SECRET)
        await add_client(session, "suspended", ["orders:read"], secret=SECRET, status="suspended")
        await add_client(
            session,
            "jwt-client",
            ["orders:read"],
            auth_method=AUTH_PRIVATE_KEY_JWT,
            jwks={"keys": [assertion_key.as_dict(private=False)]},
        )
    return Seeded(secret=SECRET, assertion_key=assertion_key)


@pytest.fixture
async def world(idp_app: FastAPI) -> World:
    await seed_world(idp_app)
    return World(idp_app)

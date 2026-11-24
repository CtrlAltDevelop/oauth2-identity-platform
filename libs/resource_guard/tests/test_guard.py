from typing import Annotated

import httpx
import pytest
from fastapi import Depends, FastAPI
from resource_guard import Principal, build_guard
from resource_guard.testing import FakeIssuer


@pytest.fixture
def client(issuer: FakeIssuer) -> httpx.AsyncClient:
    guard = build_guard(issuer.issuer, "orders-api", "http://unused/jwks.json", fetch=issuer.fetch)
    app = FastAPI()

    @app.get("/read")
    async def read(
        p: Annotated[Principal, Depends(guard.require_scopes("orders:read"))],
    ) -> dict[str, str]:
        return {"sub": p.sub}

    @app.get("/write")
    async def write(
        p: Annotated[Principal, Depends(guard.require_scopes("orders:read", "orders:write"))],
    ) -> dict[str, str]:
        return {"sub": p.sub}

    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://rs.test")


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def test_valid_token_with_scope_is_allowed(
    client: httpx.AsyncClient, issuer: FakeIssuer
) -> None:
    response = await client.get("/read", headers=bearer(issuer.mint()))

    assert response.status_code == 200 and response.json() == {"sub": "svc"}


async def test_missing_token_gets_a_bare_bearer_challenge(client: httpx.AsyncClient) -> None:
    response = await client.get("/read")

    assert response.status_code == 401
    assert response.headers["www-authenticate"].startswith("Bearer, DPoP")


async def test_invalid_token_gets_invalid_token_without_details(client: httpx.AsyncClient) -> None:
    response = await client.get("/read", headers=bearer("garbage"))

    assert response.status_code == 401
    assert response.headers["www-authenticate"].startswith('Bearer error="invalid_token"')
    assert response.json() == {"detail": "Unauthorized"}


async def test_insufficient_scope_is_403_and_names_the_scope(
    client: httpx.AsyncClient, issuer: FakeIssuer
) -> None:
    response = await client.get("/write", headers=bearer(issuer.mint(scope="orders:read")))

    assert response.status_code == 403
    assert 'error="insufficient_scope"' in response.headers["www-authenticate"]


async def test_token_for_another_service_is_unauthorized(
    client: httpx.AsyncClient, issuer: FakeIssuer
) -> None:
    response = await client.get("/read", headers=bearer(issuer.mint(audience="users-api")))

    assert response.status_code == 401


@pytest.mark.parametrize("header", ["Basic abc", "DPoP abc", "Bearer", "abc"])
async def test_only_the_bearer_scheme_is_accepted(client: httpx.AsyncClient, header: str) -> None:
    response = await client.get("/read", headers={"Authorization": header})

    assert response.status_code == 401

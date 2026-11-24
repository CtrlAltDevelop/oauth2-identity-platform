from typing import Any

import httpx
import pytest
from notify_api.config import Settings
from notify_api.main import create_app
from resource_guard.testing import FakeIssuer


@pytest.fixture
def issuer() -> FakeIssuer:
    return FakeIssuer()


@pytest.fixture
def client(issuer: FakeIssuer) -> httpx.AsyncClient:
    app = create_app(Settings(issuer=issuer.issuer, jwks_url="x"), jwks_fetch=issuer.fetch)
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://notify.test")


def bearer(issuer: FakeIssuer, sub: str = "svc", **claims: Any) -> dict[str, str]:
    token = issuer.mint(audience="notify-api", scope="notify:send", sub=sub, **claims)
    return {"Authorization": f"Bearer {token}"}


async def test_only_delegated_tokens_may_send(
    client: httpx.AsyncClient, issuer: FakeIssuer
) -> None:
    body = {"message": "hello"}

    direct = await client.post("/notify", json=body, headers=bearer(issuer, sub="u1"))
    delegated = await client.post(
        "/notify", json=body, headers=bearer(issuer, sub="u1", act={"sub": "orders-svc"})
    )

    assert direct.status_code == 403 and delegated.status_code == 202


async def test_outbox_is_per_user_and_needs_delegation(
    client: httpx.AsyncClient, issuer: FakeIssuer
) -> None:
    act = {"sub": "orders-svc"}
    await client.post(
        "/notify", json={"message": "for u1"}, headers=bearer(issuer, sub="u1", act=act)
    )
    await client.post(
        "/notify", json={"message": "for u2"}, headers=bearer(issuer, sub="u2", act=act)
    )

    mine = (await client.get("/notify", headers=bearer(issuer, sub="u1", act=act))).json()

    assert [m["message"] for m in mine] == ["for u1"] and mine[0]["by"] == "orders-svc"
    assert (await client.get("/notify", headers=bearer(issuer, sub="u1"))).status_code == 403


async def test_wrong_audience_scope_and_input_are_refused(
    client: httpx.AsyncClient, issuer: FakeIssuer
) -> None:
    act = {"sub": "orders-svc"}
    wrong_aud = {
        "Authorization": f"Bearer {issuer.mint(audience='orders-api', scope='notify:send', act=act)}"
    }
    no_scope = {
        "Authorization": f"Bearer {issuer.mint(audience='notify-api', scope='orders:read', act=act)}"
    }

    assert (
        await client.post("/notify", json={"message": "x"}, headers=wrong_aud)
    ).status_code == 401
    assert (
        await client.post("/notify", json={"message": "x"}, headers=no_scope)
    ).status_code == 403
    assert (
        await client.post("/notify", json={"message": ""}, headers=bearer(issuer, sub="u", act=act))
    ).status_code == 422
    assert (
        await client.post(
            "/notify", json={"message": "x", "extra": 1}, headers=bearer(issuer, sub="u", act=act)
        )
    ).status_code == 422
    assert (await client.get("/healthz")).status_code == 200

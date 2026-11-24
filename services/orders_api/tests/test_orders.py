import httpx
import pytest
from orders_api.config import Settings
from orders_api.main import create_app
from resource_guard.testing import FakeIssuer


@pytest.fixture
def issuer() -> FakeIssuer:
    return FakeIssuer()


@pytest.fixture
def client(issuer: FakeIssuer) -> httpx.AsyncClient:
    app = create_app(
        Settings(issuer=issuer.issuer, jwks_url="http://unused"), jwks_fetch=issuer.fetch
    )
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://orders.test")


def auth(issuer: FakeIssuer, sub: str, scope: str = "orders:read orders:write") -> dict[str, str]:
    return {"Authorization": f"Bearer {issuer.mint(sub=sub, scope=scope)}"}


async def test_health_endpoints_are_public(client: httpx.AsyncClient) -> None:
    assert (await client.get("/healthz")).status_code == 200
    assert (await client.get("/readyz")).status_code == 200


async def test_create_then_read_own_order(client: httpx.AsyncClient, issuer: FakeIssuer) -> None:
    created = await client.post(
        "/orders", json={"item": "book", "quantity": 2}, headers=auth(issuer, "alice")
    )
    order_id = created.json()["id"]

    listed = await client.get("/orders", headers=auth(issuer, "alice"))
    fetched = await client.get(f"/orders/{order_id}", headers=auth(issuer, "alice"))

    assert created.status_code == 201
    assert [o["id"] for o in listed.json()] == [order_id]
    assert fetched.json()["item"] == "book"


async def test_other_callers_cannot_see_the_order(
    client: httpx.AsyncClient, issuer: FakeIssuer
) -> None:
    created = await client.post(
        "/orders", json={"item": "book", "quantity": 1}, headers=auth(issuer, "alice")
    )
    order_id = created.json()["id"]

    bob_list = await client.get("/orders", headers=auth(issuer, "bob"))
    bob_get = await client.get(f"/orders/{order_id}", headers=auth(issuer, "bob"))

    assert bob_list.json() == []
    assert bob_get.status_code == 404


async def test_read_only_token_cannot_create(client: httpx.AsyncClient, issuer: FakeIssuer) -> None:
    response = await client.post(
        "/orders",
        json={"item": "x", "quantity": 1},
        headers=auth(issuer, "alice", scope="orders:read"),
    )

    assert response.status_code == 403


async def test_anonymous_calls_are_rejected(client: httpx.AsyncClient) -> None:
    assert (await client.get("/orders")).status_code == 401


@pytest.mark.parametrize(
    "body",
    [
        {"item": "", "quantity": 1},
        {"item": "x", "quantity": 0},
        {"item": "x", "quantity": 1, "owner": "bob"},
    ],
)
async def test_invalid_orders_are_rejected(
    client: httpx.AsyncClient, issuer: FakeIssuer, body: dict[str, object]
) -> None:
    response = await client.post("/orders", json=body, headers=auth(issuer, "alice"))

    assert response.status_code == 422


async def test_machine_and_user_subjects_do_not_share_orders(
    client: httpx.AsyncClient, issuer: FakeIssuer
) -> None:
    machine = {"Authorization": f"Bearer {issuer.mint(sub='42', scope='orders:read orders:write')}"}
    user = {
        "Authorization": "Bearer "
        + issuer.mint(sub="42", scope="orders:read orders:write", sub_type="user")
    }
    await client.post("/orders", json={"item": "x", "quantity": 1}, headers=machine)

    assert (await client.get("/orders", headers=user)).json() == []

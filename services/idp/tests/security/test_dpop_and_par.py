"""DPoP binding at the token endpoint and at resource servers; PAR (RFC 9449, RFC 9126)."""

import base64
import hashlib
import secrets

import httpx
import pytest
from fastapi import FastAPI
from joserfc.jwk import ECKey
from orders_api.config import Settings as OrdersSettings
from orders_api.main import create_app as create_orders
from world import ISSUER, REDIRECT, SECRET, World, basic, dpop_proof

TOKEN_URL = f"{ISSUER}/token"
ORDERS_URL = "http://orders.test/orders"
CC = {"grant_type": "client_credentials", "resource": "orders-api", "scope": "orders:read"}


@pytest.fixture
def key() -> ECKey:
    return ECKey.generate_key("P-256")


@pytest.fixture
async def orders(world: World) -> FastAPI:
    idp = world.http()

    async def jwks() -> dict[str, object]:
        return dict((await idp.get("/jwks.json")).json())

    settings = OrdersSettings(issuer=ISSUER, jwks_url="x", public_url="http://orders.test")
    return create_orders(settings, jwks_fetch=jwks)


def api(orders: FastAPI) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=orders), base_url="http://orders.test"
    )


async def bound_token(world: World, key: ECKey) -> str:
    c = world.http()
    first = await c.post("/token", data=CC, auth=basic("svc"),
                         headers={"DPoP": dpop_proof(key, "POST", TOKEN_URL)})  # fmt: skip
    nonce = first.headers["dpop-nonce"]
    done = await c.post("/token", data=CC, auth=basic("svc"),
                        headers={"DPoP": dpop_proof(key, "POST", TOKEN_URL, nonce)})  # fmt: skip
    assert done.json()["token_type"] == "DPoP"
    return str(done.json()["access_token"])


async def test_token_endpoint_demands_a_server_nonce(world: World, key: ECKey) -> None:
    response = await world.http().post(
        "/token", data=CC, auth=basic("svc"), headers={"DPoP": dpop_proof(key, "POST", TOKEN_URL)}
    )

    assert response.status_code == 400 and response.json()["error"] == "use_dpop_nonce"
    assert response.headers["dpop-nonce"]


async def test_a_made_up_nonce_is_rejected(world: World, key: ECKey) -> None:
    response = await world.http().post(
        "/token", data=CC, auth=basic("svc"),
        headers={"DPoP": dpop_proof(key, "POST", TOKEN_URL, "guess")},
    )  # fmt: skip

    assert response.json()["error"] == "use_dpop_nonce"


async def test_proof_for_another_endpoint_or_method_is_rejected(world: World, key: ECKey) -> None:
    c = world.http()
    wrong_url = await c.post("/token", data=CC, auth=basic("svc"),
                             headers={"DPoP": dpop_proof(key, "POST", "http://evil.test/token")})  # fmt: skip
    wrong_method = await c.post("/token", data=CC, auth=basic("svc"),
                                headers={"DPoP": dpop_proof(key, "GET", TOKEN_URL)})  # fmt: skip

    assert wrong_url.json()["error"] == wrong_method.json()["error"] == "invalid_dpop_proof"


async def test_two_dpop_headers_are_refused(world: World, key: ECKey) -> None:
    proof = dpop_proof(key, "POST", TOKEN_URL)
    response = await world.http().post(
        "/token", data=CC, auth=basic("svc"), headers=[("DPoP", proof), ("DPoP", proof)]
    )

    assert response.json()["error"] == "invalid_dpop_proof"


async def test_a_bound_token_is_useless_as_a_bearer(
    world: World, orders: FastAPI, key: ECKey
) -> None:
    token = await bound_token(world, key)

    response = await api(orders).get("/orders", headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 401


async def test_a_bound_token_needs_a_proof_from_its_own_key(
    world: World, orders: FastAPI, key: ECKey
) -> None:
    token = await bound_token(world, key)
    thief = ECKey.generate_key("P-256")
    c = api(orders)

    stolen = await c.get("/orders", headers={"Authorization": f"DPoP {token}",
                                            "DPoP": dpop_proof(thief, "GET", ORDERS_URL, token=token)})  # fmt: skip
    legit = await c.get("/orders", headers={"Authorization": f"DPoP {token}",
                                           "DPoP": dpop_proof(key, "GET", ORDERS_URL, token=token)})  # fmt: skip

    assert stolen.status_code == 401 and legit.status_code == 200


async def test_a_proof_works_once(world: World, orders: FastAPI, key: ECKey) -> None:
    token = await bound_token(world, key)
    proof = dpop_proof(key, "GET", ORDERS_URL, token=token)
    headers = {"Authorization": f"DPoP {token}", "DPoP": proof}
    c = api(orders)

    first, replay = await c.get("/orders", headers=headers), await c.get("/orders", headers=headers)

    assert first.status_code == 200 and replay.status_code == 401


@pytest.mark.parametrize("field", ["htm", "htu", "ath"])
async def test_proof_bound_to_the_wrong_request_or_token_is_rejected(
    world: World, orders: FastAPI, key: ECKey, field: str
) -> None:
    token = await bound_token(world, key)
    method = "POST" if field == "htm" else "GET"
    url = "http://orders.test/other" if field == "htu" else ORDERS_URL
    other = "a-different-token" if field == "ath" else token
    proof = dpop_proof(key, method, url, token=other)

    response = await api(orders).get(
        "/orders", headers={"Authorization": f"DPoP {token}", "DPoP": proof}
    )

    assert response.status_code == 401


async def test_dpop_bound_refresh_token_needs_the_same_key(world: World, key: ECKey) -> None:
    import idp_flow  # noqa: PLC0415
    from world import EMAIL, PASSWORD  # noqa: PLC0415

    browser = world.http()
    code, verifier = await idp_flow.authorization_code(
        browser, "web", REDIRECT, "orders:read", "orders-api", EMAIL, PASSWORD
    )
    form = {"grant_type": "authorization_code", "client_id": "web", "redirect_uri": REDIRECT,
            "code": code, "code_verifier": verifier}  # fmt: skip
    nonce = (await browser.post("/token", data=form,
                                headers={"DPoP": dpop_proof(key, "POST", TOKEN_URL)})).headers["dpop-nonce"]  # fmt: skip
    issued = (await browser.post("/token", data=form,
                                 headers={"DPoP": dpop_proof(key, "POST", TOKEN_URL, nonce)})).json()  # fmt: skip
    refresh = {
        "grant_type": "refresh_token",
        "client_id": "web",
        "refresh_token": issued["refresh_token"],
    }

    no_key = await browser.post("/token", data=refresh)
    other = ECKey.generate_key("P-256")
    wrong_key = await browser.post("/token", data=refresh,
                                   headers={"DPoP": dpop_proof(other, "POST", TOKEN_URL, nonce)})  # fmt: skip
    right_key = await browser.post("/token", data=refresh,
                                   headers={"DPoP": dpop_proof(key, "POST", TOKEN_URL, nonce)})  # fmt: skip

    assert no_key.status_code == 400 and wrong_key.status_code == 400
    assert right_key.status_code == 200 and right_key.json()["token_type"] == "DPoP"


def par_params(challenge: str) -> dict[str, str]:
    return {"client_id": "web", "response_type": "code", "redirect_uri": REDIRECT,
            "scope": "orders:read", "resource": "orders-api", "state": "abcdefgh12",
            "code_challenge": challenge, "code_challenge_method": "S256"}  # fmt: skip


def challenge_for(verifier: str) -> str:
    return (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    )


async def test_pushed_request_is_single_use(world: World) -> None:
    c = world.http()
    pushed = await c.post("/par", data=par_params(challenge_for(secrets.token_urlsafe(40))))
    uri = pushed.json()["request_uri"]

    first = await c.get("/authorize", params={"client_id": "web", "request_uri": uri})
    second = await c.get("/authorize", params={"client_id": "web", "request_uri": uri})

    assert pushed.status_code == 201 and first.status_code == 303
    assert second.status_code == 400  # error page, never a redirect


async def test_par_rejects_an_unregistered_redirect_uri(world: World) -> None:
    params = {**par_params(challenge_for("v" * 50)), "redirect_uri": "http://evil.test/cb"}

    response = await world.http().post("/par", data=params)

    assert response.status_code == 400 and response.json()["error"] == "invalid_request"


async def test_request_uri_is_bound_to_the_client_that_pushed_it(world: World) -> None:
    c = world.http()
    uri = (await c.post("/par", data=par_params(challenge_for("v" * 50)))).json()["request_uri"]

    response = await c.get("/authorize", params={"client_id": "other", "request_uri": uri})

    assert response.status_code == 400


async def test_client_requiring_par_refuses_plain_authorize(world: World) -> None:
    from idp.infra.db import models  # noqa: PLC0415
    from sqlalchemy import update  # noqa: PLC0415

    async with world.app.state.sessionmaker() as db, db.begin():
        await db.execute(
            update(models.Client).where(models.Client.client_id == "web").values(require_par=True)
        )
    params = par_params(challenge_for("v" * 50))

    response = await world.http().get("/authorize", params=params)

    assert response.status_code == 400


async def test_client_requiring_dpop_refuses_a_plain_token_request(world: World) -> None:
    from idp.infra.db import models  # noqa: PLC0415
    from sqlalchemy import update  # noqa: PLC0415

    async with world.app.state.sessionmaker() as db, db.begin():
        await db.execute(
            update(models.Client).where(models.Client.client_id == "svc").values(require_dpop=True)
        )

    response = await world.http().post("/token", data=CC, auth=basic("svc", SECRET))

    assert response.json()["error"] == "invalid_dpop_proof"

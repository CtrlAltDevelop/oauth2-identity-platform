"""Token exchange (RFC 8693) and device authorization (RFC 8628)."""

import asyncio
from typing import Any

import httpx
from joserfc import jwt
from joserfc.jwk import KeySet
from notify_api.config import Settings as NotifySettings
from notify_api.main import create_app as create_notify
from world import (
    ACCESS_TOKEN_TYPE,
    DEVICE_GRANT,
    EMAIL,
    EXCHANGE,
    ISSUER,
    PASSWORD,
    World,
    basic,
    user_tokens,
)


def exchange_form(subject: str, **extra: str) -> dict[str, str]:
    return {"grant_type": EXCHANGE, "subject_token": subject,
            "subject_token_type": ACCESS_TOKEN_TYPE, "audience": "notify-api",
            "scope": "notify:send", **extra}  # fmt: skip


async def claims_of(c: httpx.AsyncClient, token: str) -> dict[str, Any]:
    keys = KeySet.import_key_set((await c.get("/jwks.json")).json())
    return dict(jwt.decode(token, keys).claims)


async def test_exchange_issues_a_short_narrow_delegated_token(world: World) -> None:
    c, tokens = await user_tokens(world)

    response = await c.post(
        "/token", auth=basic("orders-svc"), data=exchange_form(tokens["access_token"])
    )
    claims = await claims_of(c, response.json()["access_token"])

    assert response.status_code == 200 and "refresh_token" not in response.json()
    assert claims["aud"] == "notify-api" and claims["scope"] == "notify:send"
    assert claims["act"] == {"sub": "orders-svc"} and claims["client_id"] == "orders-svc"
    assert claims["exp"] - claims["iat"] <= 120
    assert claims["sub"] == (await claims_of(c, tokens["access_token"]))["sub"]


async def test_exchange_chain_nests_act_and_is_depth_limited(world: World) -> None:
    c, tokens = await user_tokens(world)
    token, outcomes = tokens["access_token"], []
    for _ in range(4):  # the actor's own delegated token can be exchanged again, to a point
        response = await c.post("/token", auth=basic("orders-svc"), data=exchange_form(token))
        outcomes.append(response.status_code)
        if response.status_code != 200:
            break
        token = response.json()["access_token"]

    claims = await claims_of(c, token)

    assert outcomes == [200, 200, 200, 400]
    assert claims["act"]["act"]["act"] == {"sub": "orders-svc"}  # three levels, then refused


async def test_exchange_without_a_policy_or_outside_it_is_refused(world: World) -> None:
    c, tokens = await user_tokens(world)
    subject = tokens["access_token"]

    no_policy = await c.post("/token", auth=basic("orders-svc"),
                             data=exchange_form(subject, audience="orders-api"))  # fmt: skip
    wider = await c.post("/token", auth=basic("orders-svc"),
                         data=exchange_form(subject, scope="notify:send orders:read"))  # fmt: skip

    assert no_policy.json()["error"] == "unauthorized_client"
    assert wider.json()["error"] == "invalid_scope"


async def test_exchange_needs_a_confidential_client_that_serves_the_subject_audience(
    world: World,
) -> None:
    c, tokens = await user_tokens(world)

    public = await c.post(
        "/token", data={**exchange_form(tokens["access_token"]), "client_id": "web"}
    )
    stranger = await c.post("/token", auth=basic("svc"), data=exchange_form(tokens["access_token"]))

    assert public.status_code in (400, 401)
    assert stranger.status_code == 400


async def test_exchange_refuses_a_revoked_subject_session(world: World) -> None:
    c, tokens = await user_tokens(world, scope="openid orders:read")
    await c.get("/account/login")
    await c.post(
        "/account/login",
        data={"csrf_token": c.cookies.get("csrf"), "email": EMAIL, "password": PASSWORD},
    )
    await c.post("/account/sessions/revoke-all", data={"csrf_token": c.cookies.get("csrf")})

    response = await c.post(
        "/token", auth=basic("orders-svc"), data=exchange_form(tokens["access_token"])
    )

    assert response.status_code == 400


async def test_notify_api_accepts_only_delegated_tokens(world: World) -> None:
    c, tokens = await user_tokens(world)
    exchanged = (
        await c.post("/token", auth=basic("orders-svc"), data=exchange_form(tokens["access_token"]))
    ).json()["access_token"]

    async def jwks() -> dict[str, object]:
        return dict((await c.get("/jwks.json")).json())

    app = create_notify(NotifySettings(issuer=ISSUER, jwks_url="x"), jwks_fetch=jwks)
    n = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://n.test")

    delegated = await n.post(
        "/notify", headers={"Authorization": f"Bearer {exchanged}"}, json={"message": "hi"}
    )
    wrong_audience = await n.post(
        "/notify",
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
        json={"message": "hi"},
    )

    assert delegated.status_code == 202 and wrong_audience.status_code == 401


async def device_flow(world: World) -> tuple[httpx.AsyncClient, dict[str, Any]]:
    c = world.http()
    started = await c.post(
        "/device_authorization",
        data={"client_id": "cli", "scope": "orders:read", "resource": "orders-api"},
    )
    return c, started.json()


async def poll(c: httpx.AsyncClient, code: str) -> httpx.Response:
    return await c.post(
        "/token", data={"grant_type": DEVICE_GRANT, "device_code": code, "client_id": "cli"}
    )


async def approve(world: World, user_code: str, decision: str = "approve") -> httpx.Response:
    b = world.http()
    await b.get("/account/login")
    await b.post(
        "/account/login",
        data={"csrf_token": b.cookies.get("csrf"), "email": EMAIL, "password": PASSWORD},
    )
    csrf = {"csrf_token": b.cookies.get("csrf")}
    await b.post("/device", data={**csrf, "user_code": user_code.lower()})
    return await b.post(
        "/device/decision", data={**csrf, "user_code": user_code, "decision": decision}
    )


async def test_device_code_shape_and_alphabet(world: World) -> None:
    _, body = await device_flow(world)

    assert len(body["user_code"].replace("-", "")) == 8
    assert set(body["user_code"].replace("-", "")) <= set("BCDFGHJKLMNPQRSTVWXZ")
    assert body["verification_uri"].endswith("/device") and body["interval"] == 5


async def test_polling_pending_then_too_fast_then_approved_then_single_use(world: World) -> None:
    c, body = await device_flow(world)
    code = body["device_code"]

    pending = await poll(c, code)
    fast = await poll(c, code)
    await approve(world, body["user_code"])
    await asyncio.sleep(10.2)  # slow_down raised the interval to 10 s
    tokens = await poll(c, code)
    again = await poll(c, code)

    assert pending.json()["error"] == "authorization_pending"
    assert fast.json()["error"] == "slow_down"
    assert tokens.status_code == 200 and "access_token" in tokens.json()
    assert again.status_code == 400  # a device code redeems once


async def test_denied_device_request_stays_denied(world: World) -> None:
    c, body = await device_flow(world)
    await approve(world, body["user_code"], decision="deny")

    response = await poll(c, body["device_code"])

    assert response.json()["error"] == "access_denied"


async def test_device_verification_needs_a_signed_in_user_and_a_real_code(world: World) -> None:
    anonymous = await world.http().get("/device")
    b = world.http()
    await b.get("/account/login")
    await b.post(
        "/account/login",
        data={"csrf_token": b.cookies.get("csrf"), "email": EMAIL, "password": PASSWORD},
    )

    unknown = await b.post(
        "/device", data={"csrf_token": b.cookies.get("csrf"), "user_code": "BBBB-BBBB"}
    )

    assert anonymous.status_code == 303 and anonymous.headers["location"] == "/account/login"
    assert unknown.status_code == 400


async def test_device_code_belongs_to_the_client_that_asked(world: World) -> None:
    c, body = await device_flow(world)

    response = await c.post(
        "/token",
        data={"grant_type": DEVICE_GRANT, "device_code": body["device_code"], "client_id": "web"},
    )

    assert response.status_code == 400

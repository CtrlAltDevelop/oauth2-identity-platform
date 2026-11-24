"""Refresh rotation, reuse detection, code reuse, revocation and introspection (spec §8, §10.3)."""

import httpx
import idp_flow
from world import EMAIL, PASSWORD, REDIRECT, SECRET, World, basic, user_tokens


async def refresh(
    c: httpx.AsyncClient, token: str, client: str = "web", scope: str | None = None
) -> httpx.Response:
    data = {"grant_type": "refresh_token", "client_id": client, "refresh_token": token}
    return await c.post("/token", data={**data, **({"scope": scope} if scope else {})})


async def test_refresh_rotates_and_returns_a_new_token(world: World) -> None:
    browser, tokens = await user_tokens(world)

    response = await refresh(browser, tokens["refresh_token"])

    assert response.status_code == 200
    assert response.json()["refresh_token"] != tokens["refresh_token"]


async def test_reusing_a_spent_refresh_token_revokes_the_family_and_session(world: World) -> None:
    browser, tokens = await user_tokens(world)
    rotated = (await refresh(browser, tokens["refresh_token"])).json()

    replay = await refresh(browser, tokens["refresh_token"])  # the thief arrives second
    legit_next = await refresh(browser, rotated["refresh_token"])
    userinfo = await browser.get(
        "/userinfo", headers={"Authorization": f"Bearer {rotated['access_token']}"}
    )

    assert replay.status_code == 400 and replay.json()["error"] == "invalid_grant"
    assert legit_next.status_code == 400  # the whole family is dead
    assert userinfo.status_code in (401, 403)  # and so is the session behind the access token


async def test_refresh_cannot_widen_the_original_scope(world: World) -> None:
    browser, tokens = await user_tokens(world, scope="orders:read")

    response = await refresh(browser, tokens["refresh_token"], scope="orders:read orders:write")

    assert response.status_code == 400 and response.json()["error"] == "invalid_scope"


async def test_refresh_token_is_bound_to_its_client(world: World) -> None:
    browser, tokens = await user_tokens(world)

    response = await refresh(browser, tokens["refresh_token"], client="other")

    assert response.status_code == 400 and response.json()["error"] == "invalid_grant"


async def test_unknown_refresh_token_is_rejected(world: World) -> None:
    response = await refresh(world.http(), "not-a-token")

    assert response.status_code == 400 and response.json()["error"] == "invalid_grant"


async def test_authorization_code_reuse_revokes_tokens_minted_from_it(world: World) -> None:
    browser = world.http()
    code, verifier = await idp_flow.authorization_code(
        browser, "web", REDIRECT, "orders:read", "orders-api", EMAIL, PASSWORD
    )
    tokens = await idp_flow.exchange_code(browser, "web", REDIRECT, code, verifier)

    again = await browser.post(
        "/token",
        data={"grant_type": "authorization_code", "client_id": "web", "redirect_uri": REDIRECT,
              "code": code, "code_verifier": verifier},
    )  # fmt: skip
    after = await refresh(browser, tokens["refresh_token"])

    assert again.status_code == 400
    assert after.status_code == 400  # the refresh token from that code was revoked


async def test_wrong_code_verifier_is_rejected(world: World) -> None:
    browser = world.http()
    code, _ = await idp_flow.authorization_code(
        browser, "web", REDIRECT, "orders:read", "orders-api", EMAIL, PASSWORD
    )

    response = await browser.post(
        "/token",
        data={"grant_type": "authorization_code", "client_id": "web", "redirect_uri": REDIRECT,
              "code": code, "code_verifier": "x" * 64},
    )  # fmt: skip

    assert response.status_code == 400 and response.json()["error"] == "invalid_grant"


async def test_revoke_kills_the_refresh_family_and_stays_silent(world: World) -> None:
    browser, tokens = await user_tokens(world)

    revoked = await browser.post(
        "/revoke", data={"token": tokens["refresh_token"], "client_id": "web"}
    )
    unknown = await browser.post("/revoke", data={"token": "nope", "client_id": "web"})
    after = await refresh(browser, tokens["refresh_token"])

    assert revoked.status_code == 200 and unknown.status_code == 200  # no oracle
    assert after.status_code == 400


async def test_a_client_cannot_revoke_another_clients_token(world: World) -> None:
    browser, tokens = await user_tokens(world)

    await browser.post("/revoke", data={"token": tokens["refresh_token"], "client_id": "other"})

    assert (await refresh(browser, tokens["refresh_token"])).status_code == 200


async def test_introspection_reports_revoked_access_tokens_inactive(world: World) -> None:
    c = world.http()
    token = (
        await c.post("/token", auth=basic("svc"),
                     data={"grant_type": "client_credentials", "resource": "orders-api"})
    ).json()["access_token"]  # fmt: skip
    live = await c.post("/introspect", auth=basic("svc"), data={"token": token})
    await c.post("/revoke", auth=basic("svc"), data={"token": token})
    dead = await c.post("/introspect", auth=basic("svc"), data={"token": token})

    assert live.json()["active"] is True
    assert dead.json() == {"active": False}


async def test_public_clients_cannot_introspect(world: World) -> None:
    browser, tokens = await user_tokens(world)

    response = await browser.post(
        "/introspect", data={"token": tokens["access_token"], "client_id": "web"}
    )

    assert response.status_code == 401


async def test_only_a_registered_resource_server_may_introspect_others_tokens(
    world: World,
) -> None:
    c = world.http()
    token = (
        await c.post("/token", auth=basic("svc"),
                     data={"grant_type": "client_credentials", "resource": "orders-api"})
    ).json()["access_token"]  # fmt: skip

    consumer = await c.post("/introspect", auth=basic("orders-svc", SECRET), data={"token": token})

    assert consumer.json()["active"] is True  # orders-svc is registered as serving orders-api
    # `adm` merely holds other scopes: no binding, no answer
    stranger = await c.post("/introspect", auth=basic("adm"), data={"token": token})
    assert stranger.json() == {"active": False}

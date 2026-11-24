"""Logout, session revocation, connected apps and back-channel logout (spec §10.7, §12)."""

import http.server
import re
import threading
import urllib.parse
from collections.abc import Iterator
from typing import Any

import httpx
import pytest
from idp.bootstrap import add_user
from joserfc import jwt
from joserfc.jwk import KeySet
from sqlalchemy import update
from world import EMAIL, PASSWORD, World, settle, user_tokens


class Receiver:
    def __init__(self) -> None:
        self.bodies: list[dict[str, list[str]]] = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers["content-length"])
                outer.bodies.append(urllib.parse.parse_qs(self.rfile.read(length).decode()))
                self.send_response(200)
                self.end_headers()

            def log_message(self, *args: Any) -> None:
                pass

        self.server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_port}/bcl"


@pytest.fixture
def receiver() -> Iterator[Receiver]:
    r = Receiver()
    yield r
    r.server.shutdown()


async def logout(browser: httpx.AsyncClient, id_token: str, **extra: str) -> httpx.Response:
    return await browser.post(
        "/logout",
        data={"csrf_token": browser.cookies.get("csrf"), "id_token_hint": id_token,
              "post_logout_redirect_uri": "http://app.test/", "state": "xyz",
              "decision": "signout", **extra},
    )  # fmt: skip


async def prime_csrf(browser: httpx.AsyncClient, tokens: dict[str, Any]) -> None:
    await browser.get("/logout", params={"id_token_hint": tokens["id_token"]})


async def test_logout_ends_session_refresh_and_access_tokens(world: World) -> None:
    browser, tokens = await user_tokens(world, scope="openid orders:read")
    await prime_csrf(browser, tokens)

    response = await logout(browser, tokens["id_token"])
    refreshed = await browser.post(
        "/token",
        data={
            "grant_type": "refresh_token",
            "client_id": "web",
            "refresh_token": tokens["refresh_token"],
        },
    )
    userinfo = await browser.get(
        "/userinfo", headers={"Authorization": f"Bearer {tokens['access_token']}"}
    )

    assert response.status_code == 200 and "http://app.test/?state=xyz" in response.text
    assert refreshed.status_code == 400
    assert userinfo.status_code == 401  # deny:sid


async def test_logout_redirects_only_to_a_registered_uri(world: World) -> None:
    browser, tokens = await user_tokens(world, scope="openid orders:read")
    await prime_csrf(browser, tokens)

    response = await logout(
        browser, tokens["id_token"], post_logout_redirect_uri="http://evil.test/"
    )

    assert "evil.test" not in response.text and "evil.test" not in response.headers.get(
        "location", ""
    )


async def test_logout_needs_the_csrf_token(world: World) -> None:
    browser, tokens = await user_tokens(world, scope="openid orders:read")
    await prime_csrf(browser, tokens)

    forged = await browser.post("/logout", data={"csrf_token": "forged", "decision": "signout"})

    assert forged.status_code == 403


async def test_a_garbage_id_token_hint_gives_a_plain_logout_without_redirect(world: World) -> None:
    browser, tokens = await user_tokens(world, scope="openid orders:read")
    await prime_csrf(browser, tokens)

    response = await logout(browser, "not.a.jwt")

    assert "app.test" not in response.text and response.status_code in (200, 303)


async def test_back_channel_logout_token_is_signed_and_scoped(
    world: World, receiver: Receiver
) -> None:
    from idp.infra.db import models  # noqa: PLC0415

    async with world.app.state.sessionmaker() as db, db.begin():
        await db.execute(
            update(models.Client)
            .where(models.Client.client_id == "web")
            .values(backchannel_logout_uri=receiver.url)
        )
    browser, tokens = await user_tokens(world, scope="openid orders:read")
    await prime_csrf(browser, tokens)

    await logout(browser, tokens["id_token"])
    await settle(world.app)
    keys = KeySet.import_key_set((await browser.get("/jwks.json")).json())
    decoded = jwt.decode(receiver.bodies[0]["logout_token"][0], keys)

    assert decoded.header["typ"] == "logout+jwt"
    assert decoded.claims["aud"] == "web" and "nonce" not in decoded.claims
    assert "http://schemas.openid.net/event/backchannel-logout" in decoded.claims["events"]
    assert decoded.claims["sid"]


async def test_back_channel_logout_skips_internal_addresses(world: World) -> None:
    from idp.infra.backchannel import _is_public_target  # noqa: PLC0415

    assert not await _is_public_target("https://169.254.169.254/latest")
    assert not await _is_public_target("https://10.0.0.5/bcl")
    assert not await _is_public_target("https://localhost/bcl")  # loopback needs plain http
    assert await _is_public_target("http://127.0.0.1:9/bcl")  # dev loopback


async def test_user_cannot_end_someone_elses_session(world: World) -> None:
    victim, _ = await user_tokens(world)
    async with world.app.state.sessionmaker() as db, db.begin():
        await add_user(db, "bob@example.test", "bobs-long-password-1")
    bob = world.http()
    await bob.get("/account/login")
    await bob.post(
        "/account/login",
        data={
            "csrf_token": bob.cookies.get("csrf"),
            "email": "bob@example.test",
            "password": "bobs-long-password-1",
        },
    )
    # find alice's sid from her sessions page
    await victim.get("/account/login")
    await victim.post(
        "/account/login",
        data={"csrf_token": victim.cookies.get("csrf"), "email": EMAIL, "password": PASSWORD},
    )
    page = await victim.get("/account/sessions")
    sid = re.search(r'name="sid" value="([^"]+)"', page.text).group(1)  # type: ignore[union-attr]

    await bob.post(
        "/account/sessions/revoke", data={"csrf_token": bob.cookies.get("csrf"), "sid": sid}
    )
    still = await victim.get("/account/sessions")

    assert still.status_code == 200 and sid in still.text


async def test_signing_in_again_replaces_and_kills_the_old_session(world: World) -> None:
    browser, tokens = await user_tokens(world, scope="openid orders:read")
    await browser.get("/account/login")

    await browser.post(
        "/account/login",
        data={"csrf_token": browser.cookies.get("csrf"), "email": EMAIL, "password": PASSWORD},
    )
    old = await browser.get(
        "/userinfo", headers={"Authorization": f"Bearer {tokens['access_token']}"}
    )
    refreshed = await browser.post(
        "/token",
        data={
            "grant_type": "refresh_token",
            "client_id": "web",
            "refresh_token": tokens["refresh_token"],
        },
    )

    assert old.status_code == 401 and refreshed.status_code == 400


async def test_removing_app_access_revokes_its_refresh_tokens(world: World) -> None:
    from datetime import UTC, datetime  # noqa: PLC0415

    from idp.infra.db import models  # noqa: PLC0415
    from idp.infra.db.repos_auth import ConsentRepository, UserRepository  # noqa: PLC0415

    browser, tokens = await user_tokens(world)
    async with world.app.state.sessionmaker() as db, db.begin():
        user = await UserRepository(db).get_by_email(EMAIL)
        client = (
            await db.execute(
                models.Client.__table__.select().where(models.Client.client_id == "web")
            )
        ).first()
        assert user is not None
        await ConsentRepository(db).grant(
            user.id, client.id, frozenset({"orders:read"}), datetime.now(UTC)
        )
    await browser.get("/account/login")
    await browser.post(
        "/account/login",
        data={"csrf_token": browser.cookies.get("csrf"), "email": EMAIL, "password": PASSWORD},
    )
    # signing in replaced the session; take a fresh pair under the new one
    tokens = (await user_tokens(world))[1]
    page = await browser.get("/account/apps")
    assert "Remove access" in page.text

    await browser.post(
        "/account/apps/remove", data={"csrf_token": browser.cookies.get("csrf"), "client_id": "web"}
    )
    after = await browser.post(
        "/token",
        data={
            "grant_type": "refresh_token",
            "client_id": "web",
            "refresh_token": tokens["refresh_token"],
        },
    )

    assert after.status_code == 400


async def test_internal_targets_are_refused_unless_the_operator_allowlisted_the_network() -> None:
    from idp.infra.backchannel import _pin_public_address, parse_networks  # noqa: PLC0415

    internal = "https://172.20.0.5/backchannel-logout"

    assert await _pin_public_address(internal) is None  # default: public addresses only
    assert await _pin_public_address(internal, parse_networks("172.16.0.0/12")) is not None
    assert await _pin_public_address("https://10.0.0.5/x", parse_networks("172.16.0.0/12")) is None
    assert (
        await _pin_public_address("https://169.254.169.254/x", parse_networks("172.16.0.0/12"))
        is None
    )
    assert parse_networks("") == () and len(parse_networks("10.0.0.0/8, 192.168.0.0/16")) == 2

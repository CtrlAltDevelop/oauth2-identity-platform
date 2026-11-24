"""OIDC claims, userinfo, TOTP, recovery codes, lockout, email tokens (spec §8.2, §10.8)."""

import re

import httpx
import idp_flow
import pyotp
from joserfc import jwt
from joserfc.jwk import KeySet
from world import EMAIL, PASSWORD, REDIRECT, World, user_tokens


def scrub(html: str) -> str:
    """Page text with the per-request CSRF values removed, so two pages can be compared."""
    return re.sub(r'(value|data-csrf)="[^"]*"', "", re.sub(r"\s+", " ", html))


async def id_claims(browser: httpx.AsyncClient, token: str) -> dict[str, object]:
    keys = KeySet.import_key_set((await browser.get("/jwks.json")).json())
    return dict(jwt.decode(token, keys).claims)


async def sign_in_account(browser: httpx.AsyncClient) -> httpx.Response:
    await browser.get("/account/login")
    return await browser.post(
        "/account/login",
        data={"csrf_token": browser.cookies.get("csrf"), "email": EMAIL, "password": PASSWORD},
    )


async def enrol_totp(browser: httpx.AsyncClient) -> tuple[str, list[str]]:
    await sign_in_account(browser)
    csrf = {"csrf_token": browser.cookies.get("csrf")}
    page = await browser.post("/account/totp/start", data=csrf)
    secret = re.search(r"<code>([A-Z2-7]+)</code>", page.text).group(1)  # type: ignore[union-attr]
    done = await browser.post(
        "/account/totp/confirm", data={**csrf, "code": pyotp.TOTP(secret).now()}
    )
    return secret, re.findall(r"<code>([0-9a-f-]{23})</code>", done.text)


async def start_login(world: World) -> httpx.AsyncClient:
    browser = world.http()
    _, challenge = idp_flow.pkce_pair()
    await browser.get(
        "/authorize",
        params={"response_type": "code", "client_id": "web", "redirect_uri": REDIRECT,
                "scope": "openid", "state": "abcdefgh12", "code_challenge": challenge,
                "code_challenge_method": "S256"},
    )  # fmt: skip
    await browser.get("/login")
    csrf = {"csrf_token": browser.cookies.get("csrf")}
    await browser.post("/login", data={**csrf, "email": EMAIL})
    return browser


async def test_id_token_carries_nonce_at_hash_and_authentication_context(world: World) -> None:
    browser, tokens = await user_tokens(
        world, scope="openid profile email orders:read", extra={"nonce": "n-0S6_WzA2Mj"}
    )

    claims = await id_claims(browser, tokens["id_token"])

    assert claims["nonce"] == "n-0S6_WzA2Mj" and claims["aud"] == "web"
    assert claims["acr"] == "urn:idp:acr:pwd" and claims["amr"] == ["pwd"]
    assert claims["email"] == EMAIL and "at_hash" in claims and "auth_time" in claims


async def test_no_id_token_without_the_openid_scope(world: World) -> None:
    _, tokens = await user_tokens(world, scope="orders:read")

    assert "id_token" not in tokens


async def test_profile_scope_without_openid_is_refused(world: World) -> None:
    browser = world.http()
    _, challenge = idp_flow.pkce_pair()

    response = await browser.get(
        "/authorize",
        params={"response_type": "code", "client_id": "web", "redirect_uri": REDIRECT,
                "scope": "profile", "state": "abcdefgh12", "code_challenge": challenge,
                "code_challenge_method": "S256"},
    )  # fmt: skip

    assert (
        response.status_code in (302, 303) and "error=invalid_scope" in response.headers["location"]
    )


async def test_userinfo_needs_a_user_token_with_openid(world: World) -> None:
    browser, openid = await user_tokens(world, scope="openid profile orders:read")
    _, plain = await user_tokens(world, scope="orders:read")
    machine = (
        await browser.post("/token", auth=("svc", "s3cret-value-for-tests"),
                           data={"grant_type": "client_credentials", "resource": "orders-api"})
    ).json()["access_token"]  # fmt: skip

    async def get(token: str) -> httpx.Response:
        return await browser.get("/userinfo", headers={"Authorization": f"Bearer {token}"})

    assert (await get(openid["access_token"])).status_code == 200
    assert (await get(plain["access_token"])).status_code == 403
    assert (await get(machine)).status_code == 401
    assert (await browser.get("/userinfo")).status_code == 401


async def test_discovery_advertises_the_oidc_endpoints(world: World) -> None:
    body = (await world.http().get("/.well-known/openid-configuration")).json()

    assert body["userinfo_endpoint"].endswith("/userinfo")
    assert body["end_session_endpoint"].endswith("/logout")
    assert body["pushed_authorization_request_endpoint"].endswith("/par")
    assert "S256" in body["code_challenge_methods_supported"]


async def test_totp_gates_sign_in_and_each_step_works_once(world: World) -> None:
    secret, _ = await enrol_totp(world.http())
    browser = await start_login(world)
    csrf = {"csrf_token": browser.cookies.get("csrf")}
    step = await browser.post("/login/password", data={**csrf, "password": PASSWORD})
    wrong = await browser.post("/login/mfa", data={**csrf, "kind": "totp", "code": "000000"})

    assert step.status_code == 303 and step.headers["location"] == "/login/mfa"
    assert wrong.status_code == 401


async def test_a_used_totp_code_is_not_accepted_twice(world: World) -> None:
    secret, _ = await enrol_totp(world.http())  # enrolment consumed this time step already
    browser = await start_login(world)
    csrf = {"csrf_token": browser.cookies.get("csrf")}
    await browser.post("/login/password", data={**csrf, "password": PASSWORD})

    replay = await browser.post(
        "/login/mfa", data={**csrf, "kind": "totp", "code": pyotp.TOTP(secret).now()}
    )

    assert replay.status_code == 401


async def test_recovery_code_works_once_and_gives_mfa_level_sign_in(world: World) -> None:
    _, codes = await enrol_totp(world.http())
    assert len(codes) == 10

    async def login_with(code: str) -> httpx.Response:
        browser = await start_login(world)
        csrf = {"csrf_token": browser.cookies.get("csrf")}
        await browser.post("/login/password", data={**csrf, "password": PASSWORD})
        return await browser.post("/login/mfa", data={**csrf, "kind": "recovery", "code": code})

    first = await login_with(codes[0])
    second = await login_with(codes[0])

    assert first.status_code == 200 and "code=" in first.text
    assert second.status_code == 401


async def test_five_wrong_passwords_lock_the_account_even_for_the_right_one(world: World) -> None:
    for _ in range(5):
        browser = await start_login(world)
        csrf = {"csrf_token": browser.cookies.get("csrf")}
        await browser.post("/login/password", data={**csrf, "password": "wrong-password-xx"})
    browser = await start_login(world)
    csrf = {"csrf_token": browser.cookies.get("csrf")}

    locked = await browser.post("/login/password", data={**csrf, "password": PASSWORD})

    assert locked.status_code in (401, 429)  # same answer as a wrong password: no lock oracle


async def test_login_failure_is_identical_for_unknown_and_known_users(world: World) -> None:
    async def attempt(email: str) -> httpx.Response:
        browser = world.http()
        _, challenge = idp_flow.pkce_pair()
        await browser.get(
            "/authorize",
            params={"response_type": "code", "client_id": "web", "redirect_uri": REDIRECT,
                    "scope": "orders:read", "resource": "orders-api", "state": "abcdefgh12",
                    "code_challenge": challenge, "code_challenge_method": "S256"},
        )  # fmt: skip
        await browser.get("/login")
        csrf = {"csrf_token": browser.cookies.get("csrf")}
        await browser.post("/login", data={**csrf, "email": email})
        return await browser.post("/login/password", data={**csrf, "password": "wrong-password-xx"})

    known, unknown = await attempt(EMAIL), await attempt("ghost@example.test")

    assert known.status_code == unknown.status_code == 401
    assert scrub(known.text).replace(EMAIL, "X") == scrub(unknown.text).replace(
        "ghost@example.test", "X"
    )


async def test_forgot_password_answer_is_identical_for_every_address(world: World) -> None:
    async def ask(email: str) -> str:
        browser = world.http()
        await browser.get("/forgot")
        r = await browser.post(
            "/forgot", data={"csrf_token": browser.cookies.get("csrf"), "email": email}
        )
        return r.text

    a, b = await ask(EMAIL), await ask("ghost@example.test")

    assert scrub(a) == scrub(b)


async def test_reset_link_is_single_use_and_ends_other_sessions(world: World) -> None:
    from datetime import UTC, datetime, timedelta

    from idp.infra.db.repos_auth import UserRepository
    from idp.infra.db.repos_mfa import EmailTokenRepository

    async with world.app.state.sessionmaker() as db, db.begin():
        user = await UserRepository(db).get_by_email(EMAIL)
        assert user is not None
        await EmailTokenRepository(db).add(
            user.id, "reset", "tok-123", datetime.now(UTC) + timedelta(minutes=5)
        )
    browser, tokens = await user_tokens(world)

    async def reset(password: str) -> httpx.Response:
        page = world.http()
        await page.get("/reset?token=tok-123")
        return await page.post(
            "/reset",
            data={"csrf_token": page.cookies.get("csrf"), "token": "tok-123", "password": password},
        )

    weak = await reset("short")
    ok = await reset("a-brand-new-long-password")
    again = await reset("another-long-password-1")
    old_refresh = await browser.post(
        "/token",
        data={
            "grant_type": "refresh_token",
            "client_id": "web",
            "refresh_token": tokens["refresh_token"],
        },
    )

    assert weak.status_code == 400  # a typo does not burn the link
    assert ok.status_code == 200 and again.status_code == 400
    assert old_refresh.status_code == 400

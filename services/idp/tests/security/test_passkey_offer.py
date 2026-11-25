"""The optional passkey offer after a password sign-in: shown once, skippable, never forced."""

import httpx
import idp_flow
from world import EMAIL, PASSWORD, World

PARTNER_CB = "http://partner.test/cb"


def csrf(browser: httpx.AsyncClient) -> dict[str, str]:
    return {"csrf_token": browser.cookies.get("csrf") or ""}


async def start_flow(browser: httpx.AsyncClient) -> None:
    _, challenge = idp_flow.pkce_pair()
    await browser.get("/authorize", params={
        "response_type": "code", "client_id": "partner", "redirect_uri": PARTNER_CB,
        "scope": "orders:read", "resource": "orders-api", "state": "abcdefgh12",
        "code_challenge": challenge, "code_challenge_method": "S256"})  # fmt: skip


async def password_sign_in(browser: httpx.AsyncClient) -> httpx.Response:
    await browser.get("/login")
    await browser.post("/login", data={**csrf(browser), "email": EMAIL})
    return await browser.post("/login/password", data={**csrf(browser), "password": PASSWORD})


def enable(world: World) -> None:
    world.app.state.settings.passkey_prompt = True


async def test_the_offer_is_off_by_default(world: World) -> None:
    browser = world.http()
    await start_flow(browser)

    response = await password_sign_in(browser)

    assert response.headers["location"] == "/consent"


async def test_a_password_sign_in_is_offered_a_passkey_when_enabled(world: World) -> None:
    enable(world)
    browser = world.http()
    await start_flow(browser)

    response = await password_sign_in(browser)
    page = await browser.get("/passkey-offer")

    assert response.headers["location"] == "/passkey-offer"
    assert "Skip for now" in page.text and "data-passkey-register" in page.text


async def test_skipping_continues_the_flow_and_is_not_asked_again(world: World) -> None:
    enable(world)
    browser = world.http()
    await start_flow(browser)
    await password_sign_in(browser)

    skipped = await browser.post("/passkey-offer/skip", data=csrf(browser))
    await start_flow(browser)
    again = await password_sign_in(browser)

    assert skipped.status_code == 303 and skipped.headers["location"] == "/login/continue"
    assert again.headers["location"] == "/consent"


async def test_skipping_from_an_account_sign_in_lands_on_the_account(world: World) -> None:
    enable(world)
    browser = world.http()
    await browser.get("/account/login")
    form = {**csrf(browser), "email": EMAIL, "password": PASSWORD}

    signed_in = await browser.post("/account/login", data=form)
    skipped = await browser.post("/passkey-offer/skip", data=csrf(browser))

    assert signed_in.headers["location"] == "/passkey-offer"
    assert skipped.headers["location"] == "/account/security"


async def test_skipping_needs_the_form_token(world: World) -> None:
    enable(world)
    browser = world.http()
    await start_flow(browser)
    await password_sign_in(browser)

    refused = await browser.post("/passkey-offer/skip", data={})

    assert refused.status_code == 403


async def test_the_offer_page_needs_a_session(world: World) -> None:
    enable(world)
    browser = world.http()

    response = await browser.get("/passkey-offer")

    assert response.status_code == 303 and response.headers["location"] == "/"

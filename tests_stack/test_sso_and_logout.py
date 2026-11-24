"""SSO across two apps and single logout, in a real browser, on the real stack (Phase 5 output)."""

import re

import pytest
from playwright.sync_api import Browser, expect, sync_playwright

from conftest import DEMO_WEB, ISSUER, PARTNER

pytestmark = pytest.mark.stack


@pytest.fixture(scope="module")
def chrome() -> Browser:
    with sync_playwright() as p:
        try:
            browser = p.chromium.launch(channel="chrome", headless=True)
        except Exception as exc:
            pytest.skip(f"Chrome is not available: {exc}")
        yield browser  # type: ignore[misc]
        browser.close()


def test_one_sign_in_serves_both_apps_and_one_sign_out_ends_both(
    env: dict[str, str], chrome: Browser
) -> None:
    context = chrome.new_context()
    web, partner = context.new_page(), context.new_page()

    # 1. sign in to demo-web: the only time a password is typed
    web.goto(DEMO_WEB)
    web.get_by_role("link", name="Sign in").click()
    web.get_by_label("Email").fill("alice@example.test")
    web.get_by_role("button", name="Continue").click()
    web.get_by_label("Password").fill(env["SEED_USER_PASSWORD"])
    web.get_by_role("button", name="Sign in", exact=True).click()
    web.wait_for_url(re.compile(re.escape(DEMO_WEB) + "/debug"))
    expect(web.get_by_role("heading", name="Access token claims")).to_be_visible()

    # 2. the second app signs in with no password prompt: the IdP session is shared (third-party: consent)
    partner.goto(PARTNER)
    partner.get_by_role("link", name="Sign in").click()
    partner.wait_for_url(re.compile(r"/consent|/debug"))
    assert partner.get_by_label("Password").count() == 0
    if "/consent" in partner.url:
        partner.get_by_role("button", name="Allow").click()
    partner.wait_for_url(re.compile(re.escape(PARTNER) + "/debug"))
    expect(partner.get_by_role("heading", name="Access token claims")).to_be_visible()

    # 3. single logout from demo-web (RP-initiated), confirmed at the IdP
    web.goto(DEMO_WEB)
    web.get_by_role("button", name="Sign out").click()
    web.wait_for_url(re.compile(re.escape(ISSUER) + "/logout"))
    web.get_by_role("button", name="Sign out", exact=True).click()
    web.wait_for_url(re.compile(re.escape(DEMO_WEB)))

    # 4. the IdP told the other app (back-channel); its session is gone on the next request
    deadline = 15
    for _ in range(deadline * 2):
        partner.goto(f"{PARTNER}/debug")
        if partner.url.rstrip("/") == PARTNER:
            break
        partner.wait_for_timeout(500)
    assert partner.url.rstrip("/") == PARTNER, (
        "the partner app kept its session after single logout"
    )
    assert web.get_by_role("link", name="Sign in").count() == 1
    context.close()

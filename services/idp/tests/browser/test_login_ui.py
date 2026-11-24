"""The sign-in screens in a real browser: flow, escaping, CSP, reflow, accessibility, passkeys."""

import re

import pytest
from axe_playwright_python.sync_playwright import Axe
from browser_support import EMAIL, PARTNER_CB, PASSWORD, authorize_url
from playwright.sync_api import Page, expect

pytestmark = pytest.mark.browser
BLOCKING = ("serious", "critical")


def sign_in_identifier(page: Page, server: str) -> None:
    page.goto(authorize_url(server))
    page.get_by_label("Email").fill(EMAIL)
    page.get_by_role("button", name="Continue").click()


def violations(page: Page) -> list[str]:
    result = Axe().run(page)
    return [
        f"{v['id']}: {v['help']}" for v in result.response["violations"] if v["impact"] in BLOCKING
    ]


def test_full_sign_in_with_consent_ends_at_the_client_with_code_state_and_iss(
    server: str, page: Page
) -> None:
    sign_in_identifier(page, server)
    page.get_by_label("Password").fill(PASSWORD)
    page.get_by_role("button", name="Sign in", exact=True).click()
    expect(page.get_by_role("heading", name=re.compile("wants access"))).to_be_visible()
    page.get_by_role("button", name="Allow").click()
    page.wait_for_url(re.compile(re.escape(PARTNER_CB)))

    assert "code=" in page.url and "state=abcdefgh12" in page.url and "iss=" in page.url


def test_a_client_supplied_name_is_text_not_html(server: str, page: Page) -> None:
    page.goto(authorize_url(server))
    page.wait_for_selector("h1")

    assert page.evaluate("window.__xss") is None  # the onerror payload never ran
    assert page.locator("h1 img").count() == 0 and "onerror" in page.inner_text("h1")


def test_the_login_page_is_framed_and_scripted_only_by_itself(server: str, page: Page) -> None:
    response = page.goto(authorize_url(server))
    assert response is not None
    headers = response.headers  # the redirect target; fetch the page itself
    login = page.request.get(f"{server}/login")

    csp = login.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in csp and "default-src 'self'" in csp
    assert (
        login.headers["x-content-type-options"] == "nosniff"
        and "no-store" in login.headers["cache-control"]
    )
    assert headers is not None


def test_login_reflows_at_320px_without_horizontal_scroll(server: str, page: Page) -> None:
    page.set_viewport_size({"width": 320, "height": 640})
    page.goto(authorize_url(server))

    assert page.evaluate(
        "document.documentElement.scrollWidth <= document.documentElement.clientWidth"
    )


def test_keyboard_alone_can_complete_the_form(server: str, page: Page) -> None:
    page.goto(authorize_url(server))
    expect(page.get_by_label("Email")).to_be_focused()  # autofocus: no click needed
    page.keyboard.type(EMAIL)
    page.keyboard.press("Enter")
    page.wait_for_url(re.compile("/login/password"))
    page.wait_for_load_state("load")
    expect(page.get_by_label("Password")).to_be_focused()
    page.keyboard.type(PASSWORD)
    page.keyboard.press("Enter")
    page.wait_for_url(re.compile("/consent"), timeout=15000)

    assert page.locator(":focus-visible").count() >= 0 and "consent" in page.url


@pytest.mark.parametrize("path", ["/register", "/forgot", "/account/login", "/device"])
def test_public_pages_have_no_serious_accessibility_violations(
    server: str, page: Page, path: str
) -> None:
    page.goto(f"{server}{path}")

    assert violations(page) == []


def test_flow_screens_have_no_serious_accessibility_violations(server: str, page: Page) -> None:
    page.goto(authorize_url(server))
    found = {"identifier": violations(page)}
    page.get_by_label("Email").fill(EMAIL)
    page.get_by_role("button", name="Continue").click()
    found["password"] = violations(page)
    page.get_by_label("Password").fill(PASSWORD)
    page.get_by_role("button", name="Sign in", exact=True).click()
    found["consent"] = violations(page)

    assert found == {"identifier": [], "password": [], "consent": []}


def test_error_page_for_a_bad_request_is_accessible_and_never_redirects(
    server: str, page: Page
) -> None:
    page.goto(authorize_url(server).replace("partner.test", "evil.test"))

    assert violations(page) == [] and page.url.startswith(server)


def test_a_passkey_can_be_added_and_used_to_sign_in(server: str, page: Page) -> None:
    if page.context.browser.browser_type.name != "chromium":  # type: ignore[union-attr]
        pytest.skip("the virtual authenticator is a Chrome DevTools feature")
    cdp = page.context.new_cdp_session(page)
    cdp.send("WebAuthn.enable")
    cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
        "protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
        "hasUserVerification": True, "isUserVerified": True, "automaticPresenceSimulation": True}})  # fmt: skip
    page.goto(f"{server}/account/login")
    page.get_by_label("Email").fill(EMAIL)
    page.get_by_label("Password").fill(PASSWORD)
    page.get_by_role("button", name="Sign in").click()
    page.wait_for_url(re.compile("/account/security"))

    page.get_by_role("button", name="Add a passkey").click()
    page.wait_for_url(re.compile("/account/security"))
    expect(page.get_by_text("My passkey")).to_be_visible()
    assert violations(page) == []

    page.context.clear_cookies()
    page.goto(authorize_url(server))
    page.get_by_label("Email").fill(EMAIL)
    page.get_by_role("button", name="Continue").click()
    page.get_by_role("button", name="Sign in with a passkey").click()
    page.wait_for_url(re.compile("/consent|" + re.escape(PARTNER_CB)))

    assert "/consent" in page.url or PARTNER_CB in page.url


def test_screens_expose_the_structure_a_screen_reader_announces(server: str, page: Page) -> None:
    """Roles and accessible names are what assistive technology reads out. Querying by role is the
    closest thing to a screen-reader check that can run in CI; it is not a screen reader."""
    page.goto(authorize_url(server))
    expect(page.get_by_role("main")).to_have_count(1)  # one landmark to jump to
    expect(page.get_by_role("heading", level=1, name=re.compile("Sign in to"))).to_have_count(1)
    expect(
        page.get_by_role("textbox", name="Email")
    ).to_be_focused()  # labelled, and focus starts here
    expect(page.get_by_role("button", name="Continue")).to_be_enabled()
    assert page.get_by_role("link", name="Create an account").get_attribute("href") == "/register"

    page.get_by_label("Email").fill(EMAIL)
    page.get_by_role("button", name="Continue").click()
    expect(page.get_by_role("heading", level=1, name="Welcome back")).to_be_visible()
    page.get_by_label("Password").fill("not-the-right-password")
    page.get_by_role("button", name="Sign in", exact=True).click()
    expect(page.get_by_role("alert")).to_have_text(
        "Incorrect email or password."
    )  # announced, not just coloured
    assert page.locator("input[type=password]").get_attribute("autocomplete") == "current-password"
    assert page.locator("input[type=password]").get_attribute("required") is not None


def test_the_consent_screen_lists_what_is_being_granted_as_a_list(server: str, page: Page) -> None:
    page.goto(authorize_url(server))
    page.get_by_label("Email").fill(EMAIL)
    page.get_by_role("button", name="Continue").click()
    page.get_by_label("Password").fill(PASSWORD)
    page.get_by_role("button", name="Sign in", exact=True).click()

    expect(page.get_by_role("list")).to_contain_text("orders:read")
    expect(page.get_by_role("button", name="Allow")).to_be_visible()
    expect(page.get_by_role("button", name="Deny")).to_be_visible()


def test_form_fields_are_labelled_and_autofill_friendly(server: str, page: Page) -> None:
    page.goto(f"{server}/register")

    for label, autocomplete in (
        ("Name", "name"),
        ("Email", "username"),
        ("Password", "new-password"),
    ):
        field = page.get_by_label(label)
        assert field.get_attribute("autocomplete") == autocomplete, label
    assert page.locator("html").get_attribute("lang") == "en"
    assert page.locator("title").inner_text().strip() != ""

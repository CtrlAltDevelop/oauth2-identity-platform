"""Sign-in through a REAL, independent upstream OpenID provider (Dex, in a container).

Real discovery, real JWKS, real code exchange, real login screens in a real browser, and the
account-takeover rule against a provider that is not our own code."""

import base64
import os
import re
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import bcrypt
import httpx
import pytest
from browser_support import (
    EMAIL,
    PARTNER_CB,
    PASSWORD,
    authorize_url,
    free_port,
    seed_in_subprocess,
)
from playwright.sync_api import Browser, Page, expect
from testcontainers.core.container import DockerContainer
from testcontainers.core.waiting_utils import wait_for_logs

pytestmark = pytest.mark.browser
DEX_USER = "fed.user@example.test"
DEX_PASSWORD = "dex-password-123"  # noqa: S105
UNVERIFIED_COLLISION = "alice@example.test"  # exists locally: must never be adopted


@pytest.fixture(scope="module")
def federated_server(tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    tmp: Path = tmp_path_factory.mktemp("fed")
    dex_port, idp_port = free_port(), free_port()
    issuer = f"http://localhost:{dex_port}/dex"
    idp_url = f"http://localhost:{idp_port}"
    password_hash = bcrypt.hashpw(DEX_PASSWORD.encode(), bcrypt.gensalt(rounds=10)).decode()
    collision_hash = bcrypt.hashpw(DEX_PASSWORD.encode(), bcrypt.gensalt(rounds=10)).decode()
    (tmp / "dex.yaml").write_text(f"""
issuer: {issuer}
storage: {{type: memory}}
web: {{http: 0.0.0.0:5556}}
oauth2: {{skipApprovalScreen: true}}
enablePasswordDB: true
staticClients:
  - id: idp-client
    secret: dex-client-secret
    name: IdP
    redirectURIs: ["{idp_url}/login/upstream/callback"]
staticPasswords:
  - {{email: "{DEX_USER}", hash: "{password_hash}", username: fed, userID: "08a8684b-db88-4b73-90a9-3cd1661f5466"}}
  - {{email: "{UNVERIFIED_COLLISION}", hash: "{collision_hash}", username: other, userID: "19b9795c-ec99-4c84-a1ba-4de2772f6577"}}
""")
    dex = (
        DockerContainer("ghcr.io/dexidp/dex:v2.41.1")
        .with_volume_mapping(str(tmp / "dex.yaml"), "/etc/dex/config.yaml", "ro")
        .with_bind_ports(5556, dex_port)
        .with_command("dex serve /etc/dex/config.yaml")
    )
    env = {
        **os.environ, "IDP_ISSUER": idp_url, "IDP_DATABASE_URL": f"sqlite+aiosqlite:///{tmp / 'f.db'}",
        "IDP_MASTER_KEY": base64.b64encode(os.urandom(32)).decode(), "IDP_REDIS_URL": "",
        "IDP_UPSTREAM_ISSUER": issuer, "IDP_UPSTREAM_CLIENT_ID": "idp-client",
        "IDP_UPSTREAM_CLIENT_SECRET": "dex-client-secret", "IDP_UPSTREAM_NAME": "Dex",
        "IDP_CLEANUP_INTERVAL": "0", "IDP_WEBHOOK_INTERVAL": "0", "IDP_LOG_LEVEL": "WARNING",
    }  # fmt: skip
    seed_in_subprocess(env["IDP_DATABASE_URL"])
    with dex:
        wait_for_logs(dex, "listening on", timeout=60)
        proc = subprocess.Popen(  # noqa: S603
            [sys.executable, "-m", "uvicorn", "idp.main:create_app", "--factory", "--port", str(idp_port), "--log-level", "warning"],
            env=env,
        )  # fmt: skip
        try:
            for _ in range(100):
                try:
                    if httpx.get(f"{idp_url}/healthz", timeout=1).status_code == 200:
                        break
                except httpx.HTTPError:
                    time.sleep(0.1)
            yield idp_url
        finally:
            proc.terminate()
            proc.wait(timeout=10)


@pytest.fixture
def fed_page(browser: Browser) -> Iterator[Page]:
    context = browser.new_context()
    context.route(
        f"{PARTNER_CB}**", lambda route: route.fulfill(status=200, body="partner callback")
    )
    page = context.new_page()
    yield page
    context.close()


def dex_login(page: Page, email: str) -> None:
    page.wait_for_url(re.compile(r"/dex/auth"))
    page.locator("input[name=login]").fill(email)
    page.locator("input[name=password]").fill(DEX_PASSWORD)
    page.locator("button[type=submit]").click()


def test_a_new_user_signs_in_through_dex_and_a_returning_one_is_recognised(
    federated_server: str, browser: Browser
) -> None:
    for _ in range(2):  # first visit creates the account, the second finds the linked identity
        context = (
            browser.new_context()
        )  # a new context, not clear_cookies(): that crashes Playwright's WebKit driver
        context.route(
            f"{PARTNER_CB}**", lambda route: route.fulfill(status=200, body="partner callback")
        )
        page = context.new_page()
        page.goto(authorize_url(federated_server))
        page.get_by_role("link", name="Continue with Dex").click()
        dex_login(page, DEX_USER)
        page.wait_for_url(re.compile("/consent|" + re.escape(PARTNER_CB)), timeout=30000)
        if "/consent" in page.url:
            page.get_by_role("button", name="Allow").click()
            page.wait_for_url(re.compile(re.escape(PARTNER_CB)))

        assert "code=" in page.url and "iss=" in page.url
        context.close()


def test_dex_cannot_take_over_an_existing_local_account_by_email(
    federated_server: str, fed_page: Page
) -> None:
    fed_page.goto(authorize_url(federated_server))
    fed_page.get_by_role("link", name="Continue with Dex").click()
    dex_login(fed_page, UNVERIFIED_COLLISION)

    expect(fed_page.get_by_text("already has an account")).to_be_visible(timeout=30000)
    assert EMAIL == UNVERIFIED_COLLISION and PASSWORD
    assert PARTNER_CB not in fed_page.url  # no code was issued

"""Browser tests: a real uvicorn server and real Chrome (headless). Skipped without Chrome."""

import asyncio
import base64
import os
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
from browser_support import PARTNER_CB, free_port, seed
from playwright.sync_api import Browser, Page, Playwright, sync_playwright


@pytest.fixture(scope="session")
def server(tmp_path_factory: pytest.TempPathFactory) -> Iterator[str]:
    tmp: Path = tmp_path_factory.mktemp("browser")
    port = free_port()
    url = f"http://localhost:{port}"
    env = {
        **os.environ,
        "IDP_ISSUER": url,
        "IDP_DATABASE_URL": f"sqlite+aiosqlite:///{tmp / 'b.db'}",
        "IDP_MASTER_KEY": base64.b64encode(os.urandom(32)).decode(),
        "IDP_REDIS_URL": "",
        "IDP_TOKEN_RATE_LIMIT_PER_IP": "100000",
        "IDP_TOKEN_RATE_LIMIT_PER_CLIENT": "100000",
        "IDP_LOGIN_RATE_LIMIT_PER_MINUTE": "1000",  # one user signs in many times in a minute here
        "IDP_CLEANUP_INTERVAL": "0",
        "IDP_WEBHOOK_INTERVAL": "0",
        "IDP_LOG_LEVEL": "WARNING",
    }
    asyncio.run(seed(env["IDP_DATABASE_URL"]))
    proc = subprocess.Popen(  # noqa: S603
        [sys.executable, "-m", "uvicorn", "idp.main:create_app", "--factory", "--port", str(port), "--log-level", "warning"],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )  # fmt: skip
    try:
        for _ in range(100):
            try:
                if httpx.get(f"{url}/healthz", timeout=1).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.1)
        else:
            raise RuntimeError("server did not start")
        os.environ["BROWSER_TEST_DB"] = str(tmp / "b.db")
        yield url
    finally:
        proc.terminate()
        proc.wait(timeout=10)


ENGINES = [
    "chrome",
    "firefox",
    "webkit",
]  # system Chrome, Playwright's Firefox, Playwright's WebKit


@pytest.fixture(scope="session")
def playwright_driver() -> Iterator[Playwright]:
    with (
        sync_playwright() as driver
    ):  # one driver for all engines: nesting several breaks the connection
        yield driver


@pytest.fixture(scope="session", params=ENGINES)
def browser(request: pytest.FixtureRequest, playwright_driver: Playwright) -> Iterator[Browser]:
    try:
        if request.param == "chrome":
            engine = playwright_driver.chromium.launch(channel="chrome", headless=True)
        else:
            engine = getattr(playwright_driver, request.param).launch(headless=True)
    except Exception as exc:  # engine not installed on this machine
        pytest.skip(f"{request.param} is not available: {exc}")
    yield engine
    engine.close()


@pytest.fixture
def page(browser: Browser) -> Iterator[Page]:
    context = browser.new_context(viewport={"width": 1000, "height": 800})
    context.route(
        f"{PARTNER_CB}**", lambda route: route.fulfill(status=200, body="partner callback")
    )
    page = context.new_page()
    yield page
    context.close()


@pytest.fixture(autouse=True)
def forget_consent(server: str) -> None:
    """Each test starts as a first visit: no remembered consent and no second factors left behind."""
    import sqlite3  # noqa: PLC0415

    with sqlite3.connect(os.environ["BROWSER_TEST_DB"]) as db:
        for table in ("consents", "webauthn_credentials", "totp_credentials", "recovery_codes"):
            db.execute(f"DELETE FROM {table}")  # noqa: S608 - fixed names, test database

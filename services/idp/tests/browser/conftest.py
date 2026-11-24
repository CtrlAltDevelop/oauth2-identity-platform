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
from playwright.sync_api import Browser, Page, sync_playwright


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


@pytest.fixture(scope="session")
def browser() -> Iterator[Browser]:
    with sync_playwright() as p:
        try:
            chrome = p.chromium.launch(channel="chrome", headless=True)
        except Exception as exc:  # no Chrome on this machine
            pytest.skip(f"Chrome is not available: {exc}")
        yield chrome
        chrome.close()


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
    """Each test starts as a first visit: no remembered consent, no old sessions."""
    import sqlite3  # noqa: PLC0415

    with sqlite3.connect(os.environ["BROWSER_TEST_DB"]) as db:
        db.execute("DELETE FROM consents")

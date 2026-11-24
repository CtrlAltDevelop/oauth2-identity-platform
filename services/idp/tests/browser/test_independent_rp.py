"""The IdP driven by an INDEPENDENT, strict OpenID relying party (panva/openid-client v6).

Our own tests share our assumptions; this library does not. It validates discovery, the ID token
(issuer, audience, nonce, expiry, signature), state, UserInfo `sub`, refresh rotation, revocation,
PAR and DPoP with its own implementation of the RFCs. It is evidence, not certification: the
OpenID Foundation suite has not been run."""

import asyncio
import json
import os
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
import idp_flow
import pytest
from browser_support import EMAIL, PASSWORD

pytestmark = pytest.mark.browser
DIR = Path(__file__).resolve().parents[4] / "tests_conformance"
STEPS = [
    "discovery", "code_flow_pkce_nonce_idtoken", "state_mismatch_is_detected_by_the_rp", "userinfo",
    "refresh_rotation_and_revocation", "pushed_authorization_request", "dpop_client_credentials",
]  # fmt: skip


def drive(server: str) -> dict[str, dict[str, object]]:
    if shutil.which("node") is None or not (DIR / "node_modules").exists():
        pytest.skip(
            "node or tests_conformance/node_modules is missing (cd tests_conformance && npm ci)"
        )
    env = {
        **os.environ,
        "ISSUER": server,
        "RP_ID": "rp-test",
        "SVC_ID": "sdk-svc",
        "SVC_SECRET": "sdk-test-secret",
    }
    proc = subprocess.Popen(
        ["node", "rp-check.mjs"],
        cwd=DIR,
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )

    async def answer(url: str) -> str:
        async with httpx.AsyncClient(base_url=server, timeout=15) as browser:
            return await idp_flow.follow_authorization(browser, url, EMAIL, PASSWORD)

    assert proc.stdin is not None and proc.stdout is not None
    for line in proc.stdout:
        if line.startswith("AUTH_URL "):
            with ThreadPoolExecutor(
                1
            ) as pool:  # a fresh thread: Playwright may leave a loop running here
                callback = pool.submit(asyncio.run, answer(line.split(" ", 1)[1].strip())).result()
            proc.stdin.write(callback + "\n")
            proc.stdin.flush()
        elif line.startswith("RESULTS "):
            proc.wait(timeout=30)
            return dict(json.loads(line.split(" ", 1)[1]))
    raise AssertionError(f"the relying party exited without results: {proc.poll()}")


@pytest.fixture(scope="module")
def results(server: str) -> dict[str, dict[str, object]]:
    return drive(server)


@pytest.mark.parametrize("step", STEPS)
def test_an_independent_relying_party_accepts_the_idp(
    results: dict[str, dict[str, object]], step: str
) -> None:
    assert results[step]["ok"] is True, results[step]["detail"]


def test_every_step_was_actually_run(results: dict[str, dict[str, object]]) -> None:
    assert set(results) == set(STEPS)  # a missing step must not pass silently

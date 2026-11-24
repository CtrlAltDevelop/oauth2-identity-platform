"""Property-based fuzzing of the whole HTTP API from its OpenAPI document (schemathesis).

Thousands of generated requests, with and without an admin token; the contract is that nothing
the client sends can make the server answer 5xx. This found two integer-overflow 500s."""

import shutil
import subprocess
from pathlib import Path

import httpx
import pytest

pytestmark = pytest.mark.browser
OPENAPI = Path(__file__).resolve().parents[4] / "docs" / "api" / "openapi.json"
SKIP = [
    "--exclude-path",
    "/logout",
    "--exclude-path",
    "/account/privacy/delete",
]  # would end the fuzz session


def fuzz(url: str, *extra: str) -> subprocess.CompletedProcess[str]:
    exe = shutil.which("schemathesis")
    if exe is None:
        pytest.skip("schemathesis is not installed")
    cmd = [exe, "run", str(OPENAPI), "--url", url, "--checks", "not_a_server_error",
           "--max-examples", "30", "--workers", "4", *SKIP, *extra]  # fmt: skip
    return subprocess.run(cmd, capture_output=True, text=True, timeout=600, check=False)


def test_no_request_makes_the_unauthenticated_api_fail(server: str) -> None:
    result = fuzz(server)

    assert result.returncode == 0, result.stdout[-3000:]


def test_no_request_makes_the_admin_api_fail(server: str) -> None:
    issued = httpx.post(f"{server}/token", auth=("fuzz-admin", "fuzz-admin-secret"),
                        data={"grant_type": "client_credentials", "resource": "idp-admin"})  # fmt: skip
    assert issued.status_code == 200, issued.text
    token = issued.json()["access_token"]

    result = fuzz(server, "-H", f"Authorization: Bearer {token}")

    assert result.returncode == 0, result.stdout[-3000:]

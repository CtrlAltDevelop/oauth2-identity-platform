"""The TypeScript SDK on Node's test runner: unit tests, then the same client against a live IdP."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.browser
SDK = Path(__file__).resolve().parents[4] / "sdks" / "typescript"


def node(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    if shutil.which("node") is None:
        pytest.skip("node is not installed")
    return subprocess.run(
        ["node", *args],
        cwd=SDK,
        capture_output=True,
        text=True,
        env={**os.environ, **(env or {})},
        timeout=120,
        check=False,
    )  # noqa: S603,S607


def test_sdk_unit_tests_pass() -> None:
    result = node("--test", "test/client.test.mjs")

    assert result.returncode == 0, result.stdout + result.stderr


def test_sdk_works_against_the_live_idp(server: str) -> None:
    result = node(
        "--test",
        "test/live.test.mjs",
        env={"ISSUER": server, "CLIENT_ID": "sdk-svc", "CLIENT_SECRET": "sdk-test-secret"},
    )

    assert result.returncode == 0, result.stdout + result.stderr

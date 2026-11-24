"""A load smoke test: concurrent token requests must all succeed and stay far from pathological.

This is not a benchmark (docs/benchmark.md has numbers and their meaning). The latency ceiling is
deliberately generous so it only trips on a real regression: a deadlock, an unbounded queue, a
request that never finishes."""

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.browser
BENCH = Path(__file__).resolve().parents[4] / "deploy" / "scripts" / "bench.py"
P95_CEILING_MS = 8000


def test_concurrent_token_requests_all_succeed_and_none_stall(server: str) -> None:
    env = {**os.environ, "BENCH_CLIENT": "sdk-svc", "BENCH_SECRET": "sdk-test-secret"}

    result = subprocess.run(
        [sys.executable, str(BENCH), server, "120", "12"],
        capture_output=True,
        text=True,
        env=env,
        timeout=300,
        check=False,
    )  # noqa: S603

    assert result.returncode == 0, result.stderr
    assert "failures 0" in result.stdout, result.stdout
    p95 = int(re.search(r"p95 (\d+)", result.stdout).group(1))  # type: ignore[union-attr]
    assert p95 < P95_CEILING_MS, result.stdout

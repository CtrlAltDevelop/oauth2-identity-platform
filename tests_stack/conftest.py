"""End-to-end tests against the REAL compose stack (`make up` + `make seed`).

They need Docker, the images built and the stack seeded; they skip themselves if the stack is not
answering. Secrets come from the env file the stack was started with (default `.dev/stack.env`).
"""

import os
from pathlib import Path

import httpx
import pytest

ISSUER = "http://localhost:8000"
ORDERS = "http://localhost:8001"
NOTIFY = "http://localhost:8002"
DEMO_WEB = "http://localhost:3000"
PARTNER = "http://localhost:3001"
MAILPIT = "http://localhost:8025"
PROMETHEUS = "http://localhost:9090"
GRAFANA = "http://localhost:3300"
JAEGER = "http://localhost:16686"


def read_env() -> dict[str, str]:
    path = Path(os.environ.get("STACK_ENV", ".dev/stack.env"))
    values: dict[str, str] = {}
    if path.exists():
        for line in path.read_text().splitlines():
            if "=" in line and not line.startswith("#"):
                key, _, value = line.partition("=")
                values[key.strip()] = value.strip()
    return values


@pytest.fixture(scope="session")
def env() -> dict[str, str]:
    values = read_env()
    try:
        up = httpx.get(f"{ISSUER}/healthz", timeout=2).status_code == 200
    except httpx.HTTPError:
        up = False
    if not up or "SEED_USER_PASSWORD" not in values:
        pytest.skip("the compose stack is not running and seeded (make up && make seed)")
    return values


@pytest.fixture(scope="session")
def http() -> httpx.Client:
    with httpx.Client(timeout=15) as client:
        yield client  # type: ignore[misc]

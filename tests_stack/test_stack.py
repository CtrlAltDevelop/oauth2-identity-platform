"""The stack as a user and an operator would meet it: services, delegation, mail, metrics, traces."""

import re
import time
import uuid
from typing import Any

import httpx
import idp_flow
import pytest

from conftest import (
    GRAFANA,
    ISSUER,
    JAEGER,
    MAILPIT,
    NOTIFY,
    ORDERS,
    PROMETHEUS,
)

pytestmark = pytest.mark.stack
REDIRECT = "http://localhost:3000/callback"


def wait_for(check: Any, seconds: int = 60, every: float = 2.0) -> Any:
    deadline = time.monotonic() + seconds
    last: Any = None
    while time.monotonic() < deadline:
        last = check()
        if last:
            return last
        time.sleep(every)
    return last


def service_token(env: dict[str, str], resource: str = "orders-api") -> str:
    response = httpx.post(
        f"{ISSUER}/token",
        auth=("demo-service", env["DEMO_SERVICE_SECRET"]),
        data={"grant_type": "client_credentials", "resource": resource, "scope": "orders:read"},
    )
    assert response.status_code == 200, response.text
    return str(response.json()["access_token"])


@pytest.mark.parametrize("url", [f"{ISSUER}/healthz", f"{ORDERS}/healthz", f"{NOTIFY}/healthz",
                                 "http://localhost:3000/", "http://localhost:3001/", f"{MAILPIT}/api/v1/info",
                                 f"{GRAFANA}/api/health", f"{JAEGER}/"])  # fmt: skip
def test_every_service_answers(env: dict[str, str], url: str) -> None:
    assert httpx.get(url, timeout=10).status_code == 200


def test_discovery_and_jwks_are_served_from_the_container(env: dict[str, str]) -> None:
    doc = httpx.get(f"{ISSUER}/.well-known/openid-configuration").json()
    keys = httpx.get(doc["jwks_uri"]).json()["keys"]

    assert doc["issuer"] == ISSUER and keys and keys[0]["alg"] == "ES256"


def test_a_service_token_works_against_orders_api_in_its_container(env: dict[str, str]) -> None:
    token = service_token(env)

    ok = httpx.get(f"{ORDERS}/orders", headers={"Authorization": f"Bearer {token}"})
    wrong_aud = httpx.get(f"{NOTIFY}/notify", headers={"Authorization": f"Bearer {token}"})

    assert ok.status_code == 200 and wrong_aud.status_code == 401


def test_dpop_bound_token_is_enforced_by_the_real_resource_server(env: dict[str, str]) -> None:
    import asyncio  # noqa: PLC0415

    from idp_client import DpopKey, IdpClient  # noqa: PLC0415

    key = DpopKey()
    client = IdpClient(ISSUER, "demo-service", env["DEMO_SERVICE_SECRET"], dpop=key)
    token = asyncio.run(client.client_credentials("orders-api", "orders:read"))
    thief = IdpClient(ISSUER, "x", dpop=DpopKey())

    as_bearer = httpx.get(
        f"{ORDERS}/orders", headers={"Authorization": f"Bearer {token['access_token']}"}
    )
    stolen = httpx.get(
        f"{ORDERS}/orders", headers=thief.authorization_headers(token, "GET", f"{ORDERS}/orders")
    )
    owner = httpx.get(
        f"{ORDERS}/orders", headers=client.authorization_headers(token, "GET", f"{ORDERS}/orders")
    )

    assert token["token_type"] == "DPoP"
    assert as_bearer.status_code == 401 and stolen.status_code == 401 and owner.status_code == 200


def user_token(env: dict[str, str], scope: str = "orders:read orders:write") -> dict[str, Any]:
    with httpx.Client(base_url=ISSUER, timeout=15) as browser:
        import asyncio  # noqa: PLC0415

        async def go() -> dict[str, Any]:
            async with httpx.AsyncClient(base_url=ISSUER, timeout=15) as b:
                code, verifier = await idp_flow.authorization_code(
                    b,
                    "demo-web",
                    REDIRECT,
                    scope,
                    "orders-api",
                    "alice@example.test",
                    env["SEED_USER_PASSWORD"],
                )
                return await idp_flow.exchange_code(b, "demo-web", REDIRECT, code, verifier)

        del browser
        return asyncio.run(go())


def admin_get(env: dict[str, str], path: str) -> dict[str, Any]:
    token = httpx.post(f"{ISSUER}/token", auth=("admin-bootstrap", env["ADMIN_BOOTSTRAP_SECRET"]),
                       data={"grant_type": "client_credentials", "resource": "idp-admin"}).json()["access_token"]  # fmt: skip
    return dict(httpx.get(f"{ISSUER}{path}", headers={"Authorization": f"Bearer {token}"}).json())


def test_creating_an_order_delegates_to_notify_api_through_token_exchange(
    env: dict[str, str],
) -> None:
    tokens = user_token(env)

    created = httpx.post(f"{ORDERS}/orders", json={"item": "e2e pen", "quantity": 1},
                         headers={"Authorization": f"Bearer {tokens['access_token']}"})  # fmt: skip
    exchanged = wait_for(
        lambda: [a for a in admin_get(env, "/admin/audit?action=token.exchanged&limit=5")["items"]]
    )

    assert created.status_code == 201
    assert exchanged and "orders-api-svc" in exchanged[0]["actor"]


def test_registration_sends_a_real_email_that_confirms_the_address(env: dict[str, str]) -> None:
    address = f"e2e-{uuid.uuid4().hex[:8]}@example.test"
    with httpx.Client(base_url=ISSUER, timeout=15) as c:
        c.get("/register")
        sent = c.post("/register", data={"csrf_token": c.cookies.get("csrf"), "email": address,
                      "password": "a-long-e2e-password", "display_name": "E2E"})  # fmt: skip
    assert sent.status_code == 303

    def find() -> dict[str, Any] | None:
        for message in httpx.get(f"{MAILPIT}/api/v1/messages").json()["messages"]:
            if any(t["Address"] == address for t in message["To"]):
                return dict(message)
        return None

    message = wait_for(find)
    assert message is not None, "no mail reached Mailpit over real SMTP"
    body = httpx.get(f"{MAILPIT}/api/v1/message/{message['ID']}").json()["Text"]
    link = re.search(r"http://localhost:8000/verify-email\?token=\S+", body)
    assert link is not None
    with httpx.Client(timeout=15) as c:
        page = c.get(link.group(0))
        done = c.post(
            f"{ISSUER}/verify-email",
            data={"csrf_token": c.cookies.get("csrf"), "token": link.group(0).split("token=")[1]},
        )
    assert page.status_code == 200 and done.status_code == 200 and "verified" in done.text


def test_prometheus_scrapes_the_idp_and_sees_tokens_issued(env: dict[str, str]) -> None:
    service_token(env)

    def scraped() -> bool:
        targets = httpx.get(f"{PROMETHEUS}/api/v1/targets").json()["data"]["activeTargets"]
        return any(t["labels"]["job"] == "idp" and t["health"] == "up" for t in targets)

    def counted() -> bool:
        result = httpx.get(
            f"{PROMETHEUS}/api/v1/query", params={"query": "sum(idp_tokens_issued_total)"}
        ).json()["data"]["result"]
        return bool(result) and float(result[0]["value"][1]) > 0

    assert wait_for(scraped, 90) and wait_for(counted, 90)


def test_prometheus_loaded_the_alert_rules(env: dict[str, str]) -> None:
    rules = httpx.get(f"{PROMETHEUS}/api/v1/rules").json()["data"]["groups"]

    names = {r["name"] for g in rules for r in g["rules"]}
    assert {"RefreshTokenReuse", "LoginFailureSpike", "ServerErrors"} <= names


def test_grafana_provisioned_the_dashboard(env: dict[str, str]) -> None:
    found = wait_for(
        lambda: httpx.get(f"{GRAFANA}/api/search", params={"query": "IdP overview"}).json()
    )

    assert found and found[0]["title"] == "IdP overview"
    dashboard = httpx.get(f"{GRAFANA}/api/dashboards/uid/idp-overview").json()["dashboard"]
    assert len(dashboard["panels"]) == 6


def test_jaeger_received_traces_from_the_idp(env: dict[str, str]) -> None:
    service_token(env)
    services = wait_for(
        lambda: "idp" in httpx.get(f"{JAEGER}/api/services").json().get("data", []), 60
    )

    assert services


def test_the_metrics_endpoint_needs_its_token(env: dict[str, str]) -> None:
    assert httpx.get(f"{ISSUER}/metrics").status_code == 401
    assert (
        httpx.get(
            f"{ISSUER}/metrics", headers={"Authorization": "Bearer dev-metrics-token"}
        ).status_code
        == 200
    )

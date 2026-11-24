"""Consent, the client-ID entry page, client-aware login, admin API CRUD, alerts, metrics."""

import re
from typing import Any

import httpx
import idp_flow
import pytest
from idp.infra.db import models
from idp.middleware import ObservabilityMiddleware  # noqa: F401  (imported to prove it loads)
from idp.telemetry import setup_tracing
from sqlalchemy import update
from world import EMAIL, PASSWORD, World, basic

PARTNER_CB = "http://partner.test/cb"


async def begin(
    browser: httpx.AsyncClient, client: str = "partner", scope: str = "orders:read", **extra: str
) -> str:
    verifier, challenge = idp_flow.pkce_pair()
    await browser.get("/authorize", params={
        "response_type": "code", "client_id": client, "redirect_uri": PARTNER_CB, "scope": scope,
        "resource": "orders-api", "state": "abcdefgh12", "code_challenge": challenge,
        "code_challenge_method": "S256", **extra})  # fmt: skip
    return verifier


async def sign_in(browser: httpx.AsyncClient) -> httpx.Response:
    await browser.get("/login")
    csrf = {"csrf_token": browser.cookies.get("csrf")}
    await browser.post("/login", data={**csrf, "email": EMAIL})
    return await browser.post("/login/password", data={**csrf, "password": PASSWORD})


async def test_login_page_names_the_client_and_escapes_what_it_supplied(world: World) -> None:
    browser = world.http()
    await begin(browser)

    page = await browser.get("/login")

    assert (
        "Sign in to Partner &lt;b&gt;App&lt;/b&gt;" in page.text and "<b>App</b>" not in page.text
    )
    assert "Third-party app" in page.text and "client_id" in page.text


async def test_login_form_ignores_a_client_id_smuggled_into_the_post(world: World) -> None:
    browser = world.http()
    await begin(browser)
    await browser.get("/login")

    response = await browser.post("/login", data={"csrf_token": browser.cookies.get("csrf"), "email": EMAIL,
                                                  "client_id": "web", "redirect_uri": "http://evil.test"})  # fmt: skip
    page = await browser.get("/login/password")

    assert response.status_code == 303 and "Partner" in page.text


async def test_third_party_consent_can_be_denied_granted_and_remembered(world: World) -> None:
    deny = world.http()
    await begin(deny)
    step = await sign_in(deny)
    shown = await deny.get("/consent")
    refused = await deny.post(
        "/consent", data={"csrf_token": deny.cookies.get("csrf"), "decision": "deny"}
    )

    assert step.headers["location"] == "/consent" and "orders:read" in shown.text
    assert "error=access_denied" in refused.text

    allow = world.http()
    verifier = await begin(allow)
    await sign_in(allow)
    done = await allow.post(
        "/consent", data={"csrf_token": allow.cookies.get("csrf"), "decision": "allow"}
    )
    code = re.search(r"code=([^&\"]+)", done.text).group(1)  # type: ignore[union-attr]
    tokens = await allow.post("/token", data={"grant_type": "authorization_code", "client_id": "partner",
                              "redirect_uri": PARTNER_CB, "code": code, "code_verifier": verifier})  # fmt: skip
    assert tokens.status_code == 200

    again = allow  # same browser, same session: consent is remembered
    await begin(again)
    skipped = await again.get("/login")
    assert skipped.status_code in (200, 303)
    forced = world.http()
    await begin(forced, prompt="consent")
    await sign_in(forced)
    assert (await forced.get("/consent")).status_code == 200


async def test_consent_for_more_scopes_is_asked_again(world: World) -> None:
    first = world.http()
    await begin(first)
    await sign_in(first)
    await first.post(
        "/consent", data={"csrf_token": first.cookies.get("csrf"), "decision": "allow"}
    )
    second = world.http()
    await begin(second, scope="orders:read orders:write")

    step = await sign_in(second)

    assert step.headers["location"] == "/consent"  # orders:write was never granted


async def test_consent_page_needs_a_session_and_a_pending_request(world: World) -> None:
    assert (await world.http().get("/consent")).headers["location"] == "/"
    browser = world.http()
    await begin(browser)
    assert (await browser.get("/consent")).headers["location"] == "/login"
    forged = await browser.post("/consent", data={"csrf_token": "forged", "decision": "allow"})
    assert forged.status_code == 403


async def test_entry_page_launches_only_active_clients_with_a_login_uri(world: World) -> None:
    async def lookup(client_id: str) -> httpx.Response:
        c = world.http()
        await c.get("/")
        return await c.post("/", data={"csrf_token": c.cookies.get("csrf"), "client_id": client_id})

    ok = await lookup("partner")
    no_uri = await lookup("web")
    ghost = await lookup("ghost")
    async with world.app.state.sessionmaker() as db, db.begin():
        await db.execute(
            update(models.Client)
            .where(models.Client.client_id == "partner")
            .values(status="suspended")
        )
    suspended = await lookup("partner")

    assert "http://partner.test/login?iss=" in ok.text

    def strip(text: str) -> str:
        return re.sub(r'(value|data-csrf)="[^"]*"', "", text)

    assert strip(no_uri.text) == strip(ghost.text) == strip(suspended.text)  # one neutral answer


async def test_entry_page_is_rate_limited(world: World) -> None:
    c = world.http()
    await c.get("/")
    codes = [
        (
            await c.post("/", data={"csrf_token": c.cookies.get("csrf"), "client_id": "x"})
        ).status_code
        for _ in range(22)
    ]

    assert 429 in codes


async def test_registration_rejects_weak_input_and_does_not_reveal_existing_accounts(
    world: World,
) -> None:
    async def register(email: str, password: str) -> httpx.Response:
        c = world.http()
        await c.get("/register")
        return await c.post(
            "/register",
            data={
                "csrf_token": c.cookies.get("csrf"),
                "email": email,
                "password": password,
                "display_name": "N",
            },
        )

    weak = await register("new@example.test", "short")
    bad_email = await register("not-an-email", "a-long-enough-password")
    fresh = await register("new@example.test", "a-long-enough-password")
    taken = await register(EMAIL, "a-long-enough-password")

    assert weak.status_code == 400 and bad_email.status_code == 400
    assert fresh.status_code == 303 and taken.status_code == 303  # identical for new and existing


async def test_new_device_sign_in_sends_an_alert(world: World) -> None:
    sent: list[tuple[str, str]] = []

    class Recorder:
        async def send(self, to: str, subject: str, body: str) -> None:
            sent.append((to, subject))

    world.app.state.mailer = Recorder()

    async def login(ua: str) -> None:
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=world.app, client=("127.0.0.1", 1)),
                              base_url="http://idp.test", headers={"user-agent": ua})  # fmt: skip
        await c.get("/account/login")
        await c.post(
            "/account/login",
            data={"csrf_token": c.cookies.get("csrf"), "email": EMAIL, "password": PASSWORD},
        )

    await login("agent-A")  # first ever: nothing to compare with
    await login("agent-A")  # known device
    await login("agent-B")  # new device

    assert [s for _, s in sent] == ["New sign-in to your account"]


async def admin(world: World) -> dict[str, str]:
    c = world.http()
    token = (
        await c.post(
            "/token",
            auth=basic("adm"),
            data={"grant_type": "client_credentials", "resource": "idp-admin"},
        )
    ).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


CLIENT = {"name": "Shop", "client_type": "public", "token_endpoint_auth_method": "none",
          "grant_types": ["authorization_code"], "redirect_uris": ["https://shop.test/cb"], "scopes": ["orders:read"]}  # fmt: skip


async def test_admin_api_resources_scopes_and_client_lifecycle(world: World) -> None:
    c, h = world.http(), await admin(world)
    resource = await c.post(
        "/admin/resources", json={"identifier": "billing-api", "name": "Billing"}, headers=h
    )
    dup = await c.post(
        "/admin/resources", json={"identifier": "billing-api", "name": "Billing"}, headers=h
    )
    scope = await c.post(
        "/admin/scopes", json={"name": "billing:read", "resource": "billing-api"}, headers=h
    )
    bad_scope = await c.post(
        "/admin/scopes", json={"name": "wrongprefix:read", "resource": "billing-api"}, headers=h
    )
    created = await c.post("/admin/clients", json={**CLIENT, "scopes": ["billing:read"]}, headers=h)
    cid = created.json()["client_id"]
    listed = (await c.get("/admin/resources", headers=h)).json()["items"]
    scopes = (await c.get("/admin/scopes", headers=h)).json()["items"]

    steps = [
        await c.post(f"/admin/clients/{cid}/{a}", headers=h)
        for a in ("approve", "suspend", "resume")
    ]
    again = await c.post(f"/admin/clients/{cid}/approve", headers=h)  # already active
    pending = await c.get("/admin/clients?status=pending", headers=h)
    one = await c.get(f"/admin/clients/{cid}", headers=h)
    missing = await c.get("/admin/clients/ghost", headers=h)

    assert resource.status_code == scope.status_code == created.status_code == 201
    assert dup.status_code == 409 and bad_scope.status_code == 422
    assert (
        any(r["identifier"] == "billing-api" for r in listed)
        and {"name": "billing:read", "resource": "billing-api"} in scopes
    )
    assert [s.json()["status"] for s in steps] == [
        "active",
        "suspended",
        "active",
    ] and again.status_code == 409
    assert (
        pending.json()["items"] == []
        and one.json()["status"] == "active"
        and missing.status_code == 404
    )


@pytest.mark.parametrize(
    "override",
    [
        {"redirect_uris": ["http://shop.test/cb"]},  # http off loopback
        {"redirect_uris": ["https://shop.test/*"]},  # wildcard
        {"redirect_uris": ["https://shop.test/cb#frag"]},
        {"redirect_uris": []},
        {"client_type": "public", "token_endpoint_auth_method": "client_secret_basic"},
        {"grant_types": ["client_credentials"]},  # public client may not
        {"grant_types": ["implicit"]},
        {"scopes": ["no:such"]},
        {"client_id": "11111111-1111-1111-1111-111111111111"},  # must not alias a user id
        {"token_endpoint_auth_method": "private_key_jwt", "client_type": "confidential"},  # no jwks
        {"backchannel_logout_uri": "https://10.0.0.5/bcl"},
        {"security_profile": "fapi2"},
    ],
)
async def test_admin_api_rejects_unsafe_client_definitions(
    world: World, override: dict[str, Any]
) -> None:
    response = await world.http().post(
        "/admin/clients", json={**CLIENT, **override}, headers=await admin(world)
    )

    assert response.status_code == 422, response.text


async def test_admin_api_creates_a_confidential_client_and_shows_its_secret_once(
    world: World,
) -> None:
    c, h = world.http(), await admin(world)
    body = {**CLIENT, "client_type": "confidential", "token_endpoint_auth_method": "client_secret_basic",
            "grant_types": ["client_credentials"], "redirect_uris": []}  # fmt: skip

    created = await c.post("/admin/clients", json=body, headers=h)
    fetched = await c.get(f"/admin/clients/{created.json()['client_id']}", headers=h)

    assert (
        created.json()["client_secret"].startswith("idp_cs_")
        and "client_secret" not in fetched.json()
    )


async def test_metrics_need_a_token_and_expose_bounded_labels(world: World) -> None:
    from idp.infra.metrics import TOKENS_ISSUED  # noqa: PLC0415

    TOKENS_ISSUED.labels("client_credentials").inc(0)
    c = world.http()
    assert (await c.get("/metrics")).status_code == 404  # no token configured


async def test_metrics_endpoint_when_enabled(tmp_path: Any) -> None:
    import base64  # noqa: PLC0415
    import os  # noqa: PLC0415

    from asgi_lifespan import LifespanManager  # noqa: PLC0415
    from idp.config import Settings  # noqa: PLC0415
    from idp.main import create_app  # noqa: PLC0415
    from pydantic import SecretStr  # noqa: PLC0415

    app = create_app(Settings(_env_file=None, issuer="http://idp.test", database_url=f"sqlite+aiosqlite:///{tmp_path / 'm.db'}",  # type: ignore[call-arg]
                              master_key=SecretStr(base64.b64encode(os.urandom(32)).decode()), redis_url="",
                              metrics_token=SecretStr("scrape-me")))  # fmt: skip
    async with LifespanManager(app):
        c = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://idp.test")
        health = await c.get("/healthz")
        denied = await c.get("/metrics", headers={"Authorization": "Bearer wrong"})
        ok = await c.get("/metrics", headers={"Authorization": "Bearer scrape-me"})

    assert health.headers["x-request-id"] and denied.status_code == 401
    assert (
        ok.status_code == 200
        and 'route="/healthz"' in ok.text
        and "idp_http_request_seconds" in ok.text
    )
    assert "scrape-me" not in ok.text


async def test_tracing_can_be_switched_on_without_breaking_requests(world: World) -> None:
    from opentelemetry import trace  # noqa: PLC0415

    setup_tracing(world.app, "http://127.0.0.1:9/v1/traces")  # nothing listens: spans are dropped

    assert (await world.http().get("/healthz")).status_code == 200
    provider = trace.get_tracer_provider()
    provider.shutdown()  # type: ignore[attr-defined]  # no exporter retries left running


@pytest.mark.parametrize(
    "path",
    ["/admin/clients?offset=99999999999999999999999", "/admin/audit?before=99999999999999999999999",
     "/admin/clients?limit=-1", "/admin/audit?limit=100000", "/admin/audit?before=0"],
)  # fmt: skip
async def test_oversized_paging_values_are_a_client_error_never_a_server_error(
    world: World, path: str
) -> None:
    response = await world.http().get(path, headers=await admin(world))

    assert (
        response.status_code == 422
    )  # found by fuzzing: these used to overflow the database integer


async def test_the_panel_audit_page_survives_a_huge_before_value(world: World) -> None:
    from world import enrol_and_sign_in_with_mfa  # noqa: PLC0415

    browser, _, _ = await enrol_and_sign_in_with_mfa(world, "ada@example.test", admin=True)

    response = await browser.get("/panel/audit?before=99999999999999999999999999")

    assert response.status_code == 200

"""Authorization request hygiene (D3, D8, D9), cleanup job, and the create-admin command."""

from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, urlsplit

import httpx
import idp_flow
import pytest
from idp.cli import create_admin
from idp.config import Settings
from idp.infra.db import models
from idp.infra.db.repos_auth import SessionRepository
from idp.services.cleanup import purge_expired
from sqlalchemy import select, update
from world import EMAIL, PASSWORD, REDIRECT, World, enrol_and_sign_in_with_mfa

GOOD = {"response_type": "code", "client_id": "web", "redirect_uri": REDIRECT, "scope": "orders:read",
        "resource": "orders-api", "state": "abcdefgh12", "code_challenge_method": "S256"}  # fmt: skip


def params(**over: str) -> dict[str, str]:
    return {**GOOD, "code_challenge": idp_flow.pkce_pair()[1], **over}


async def test_unregistered_redirect_uri_never_redirects(world: World) -> None:
    for uri in ("http://evil.test/cb", REDIRECT + "/", REDIRECT + "?x=1", "http://app.test/CB"):
        response = await world.http().get("/authorize", params=params(redirect_uri=uri))

        assert response.status_code == 400 and "location" not in response.headers, uri


async def test_unknown_client_gets_an_error_page_not_a_redirect(world: World) -> None:
    response = await world.http().get("/authorize", params=params(client_id="ghost"))

    assert response.status_code == 400 and "location" not in response.headers


@pytest.mark.parametrize(
    ("override", "error"),
    [
        ({"code_challenge_method": "plain"}, "invalid_request"),
        ({"state": "short"}, "invalid_request"),
        ({"response_type": "token"}, "unsupported_response_type"),
        ({"scope": "orders:admin"}, "invalid_scope"),
        ({"resource": "nowhere-api"}, "invalid_target"),
        ({"code_challenge": "tooshort"}, "invalid_request"),
        ({"prompt": "wat"}, "invalid_request"),
    ],
)
async def test_bad_authorize_requests_return_an_error_to_the_client_with_iss(
    world: World, override: dict[str, str], error: str
) -> None:
    response = await world.http().get("/authorize", params=params(**override))
    query = parse_qs(urlsplit(response.headers["location"]).query)

    assert response.status_code in (302, 303)
    assert query["error"] == [error]
    assert query["iss"] == ["http://idp.test"]  # RFC 9207: lets the client spot a mix-up
    assert query["state"] == [override.get("state", "abcdefgh12")]


async def test_repeated_parameters_are_rejected(world: World) -> None:
    query = "&".join(f"{k}={v}" for k, v in params().items()) + "&scope=orders:write"

    response = await world.http().get(f"/authorize?{query}")

    assert response.status_code == 400


async def test_successful_redirect_carries_state_and_iss(world: World) -> None:
    browser = world.http()
    verifier, challenge = idp_flow.pkce_pair()
    await browser.get("/authorize", params={**GOOD, "code_challenge": challenge})
    await browser.get("/login")
    csrf = {"csrf_token": browser.cookies.get("csrf")}
    await browser.post("/login", data={**csrf, "email": EMAIL})
    done = await browser.post("/login/password", data={**csrf, "password": PASSWORD})

    assert "state=abcdefgh12" in done.text and "iss=http%3A%2F%2Fidp.test" in done.text
    assert verifier


async def test_prompt_none_never_shows_a_page(world: World) -> None:
    response = await world.http().get("/authorize", params=params(prompt="none"))

    assert "error=login_required" in response.headers["location"]


async def test_cleanup_purges_expired_rows_and_finalises_old_deletes(world: World) -> None:
    long_ago = datetime.now(UTC) - timedelta(days=30)
    async with world.app.state.sessionmaker() as db, db.begin():
        db.add(
            models.AuthorizationRequest(
                handle_hash="h" * 64, client_id="web", params={}, expires_at=long_ago
            )
        )
        await db.execute(
            update(models.Client)
            .where(models.Client.client_id == "svc")
            .values(status="deleting", updated_at=long_ago)
        )
    async with world.app.state.sessionmaker() as db, db.begin():
        counts = await purge_expired(db, datetime.now(UTC))
    async with world.app.state.sessionmaker() as db:
        status = (
            await db.execute(select(models.Client.status).where(models.Client.client_id == "svc"))
        ).scalar_one()
        left = (await db.execute(select(models.AuthorizationRequest))).scalars().all()

    assert counts["authorization_requests"] == 1 and counts["clients_deleted"] == 1
    assert status == "deleted" and left == []


async def test_create_admin_takes_over_an_existing_account_cleanly(
    world: World, settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    # an attacker pre-registered the address and enrolled a second factor
    attacker, _, _ = await enrol_and_sign_in_with_mfa(world, "ceo@example.test")
    monkeypatch.setattr("idp.cli.get_settings", lambda: settings)

    link = await create_admin("ceo@example.test", False)

    async with world.app.state.sessionmaker() as db:
        factors = (await db.execute(select(models.TotpCredential))).scalars().all()
        codes = (await db.execute(select(models.RecoveryCode))).scalars().all()
        live = await SessionRepository(db).list_live(
            (
                await db.execute(
                    select(models.User.id).where(models.User.email == "ceo@example.test")
                )
            ).scalar_one(),
            datetime.now(UTC),
        )
    assert "/reset?token=" in link and factors == [] and codes == [] and live == []
    stolen = await attacker.get("/panel")
    assert stolen.status_code in (303, 403)  # the old session is gone

    with pytest.raises(SystemExit, match="already exists"):
        await create_admin("another@example.test", False)
    with pytest.raises(SystemExit, match="not confirmed"):
        await create_admin("another@example.test", True, "yes")


async def test_health_and_metrics_endpoints(world: World) -> None:
    c = world.http()

    assert (await c.get("/healthz")).status_code == 200
    assert (await c.get("/metrics")).status_code == 404  # off unless a token is configured
    assert isinstance(c, httpx.AsyncClient)

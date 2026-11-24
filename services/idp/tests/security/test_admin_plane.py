"""Admin API and panel: scopes, two-person rule, audit chain, lifecycle, registration."""

import re
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
from idp.api.deps import approval_service
from idp.bootstrap import add_user
from idp.infra.db import models
from idp.infra.db.repos_admin import RoleRepository
from idp.services.admin_actions import ApprovalError
from pydantic import SecretStr
from sqlalchemy import update
from starlette.requests import Request
from world import EMAIL, PASSWORD, SECRET, World, basic, user_tokens


async def admin_headers(world: World) -> dict[str, str]:
    c = world.http()
    token = (
        await c.post("/token", auth=basic("adm"),
                     data={"grant_type": "client_credentials", "resource": "idp-admin"})
    ).json()["access_token"]  # fmt: skip
    return {"Authorization": f"Bearer {token}"}


def fake_request(world: World) -> Request:
    return Request({"type": "http", "app": world.app, "headers": [], "client": ("127.0.0.1", 1)})


CLIENT_BODY: dict[str, Any] = {
    "name": "Shop", "client_type": "public", "token_endpoint_auth_method": "none",
    "grant_types": ["authorization_code"], "redirect_uris": ["https://shop.test/cb"],
    "scopes": ["orders:read"],
}  # fmt: skip


async def test_admin_api_refuses_missing_wrong_audience_and_non_admin_tokens(world: World) -> None:
    c = world.http()
    machine = (
        await c.post("/token", auth=basic("svc"),
                     data={"grant_type": "client_credentials", "resource": "orders-api"})
    ).json()["access_token"]  # fmt: skip
    _, user = await user_tokens(world)

    for header in (
        {},
        {"Authorization": f"Bearer {machine}"},
        {"Authorization": f"Bearer {user['access_token']}"},
    ):
        for path in (
            "/admin/clients",
            "/admin/keys",
            "/admin/audit",
            "/admin/users",
            "/admin/approvals",
        ):
            assert (await c.get(path, headers=header)).status_code in (401, 403), path


async def test_read_scope_alone_cannot_change_things(world: World) -> None:
    c = world.http()
    headers = await admin_headers(world)  # adm has read + clients, not keys/users/approve

    assert (await c.post("/admin/keys/rotate", headers=headers)).status_code == 403
    assert (
        await c.post(
            "/admin/approvals/00000000-0000-0000-0000-000000000000/approve", headers=headers
        )
    ).status_code == 403


async def test_admin_scopes_cannot_be_granted_through_the_api(world: World) -> None:
    c = world.http()
    body = {**CLIENT_BODY, "client_type": "confidential", "token_endpoint_auth_method": "client_secret_basic",
            "grant_types": ["client_credentials"], "redirect_uris": [], "scopes": ["idp:admin:approve"]}  # fmt: skip

    response = await c.post("/admin/clients", json=body, headers=await admin_headers(world))

    assert response.status_code == 422


async def test_etag_if_match_and_idempotency(world: World) -> None:
    c, h = world.http(), await admin_headers(world)
    created = await c.post(
        "/admin/clients", json=CLIENT_BODY, headers={**h, "Idempotency-Key": "k1"}
    )
    cid = created.json()["client_id"]
    replay = await c.post(
        "/admin/clients", json=CLIENT_BODY, headers={**h, "Idempotency-Key": "k1"}
    )
    etag = (await c.get(f"/admin/clients/{cid}", headers=h)).headers["etag"]

    missing = await c.patch(f"/admin/clients/{cid}", json={"name": "A"}, headers=h)
    stale = await c.patch(
        f"/admin/clients/{cid}", json={"name": "A"}, headers={**h, "If-Match": '"x"'}
    )
    ok = await c.patch(f"/admin/clients/{cid}", json={"name": "A"}, headers={**h, "If-Match": etag})
    reused = await c.patch(
        f"/admin/clients/{cid}", json={"name": "B"}, headers={**h, "If-Match": etag}
    )

    assert replay.headers["idempotent-replay"] == "true" and replay.json()["client_id"] == cid
    assert "client_secret" not in replay.json()
    assert (missing.status_code, stale.status_code, ok.status_code, reused.status_code) == (
        428,
        412,
        200,
        412,
    )


async def test_requester_cannot_approve_their_own_request_but_another_admin_can(
    world: World,
) -> None:
    async with world.app.state.sessionmaker() as db, db.begin():
        outcome = await approval_service(fake_request(world), db, "alice").submit(
            "keys.rotate", {}, "alice"
        )
    assert outcome.executed is False and outcome.approval_id is not None

    async with world.app.state.sessionmaker() as db, db.begin():
        with pytest.raises(ApprovalError) as own:
            await approval_service(fake_request(world), db, "alice").decide(
                outcome.approval_id, "alice", True
            )
    assert own.value.status == 403

    async with world.app.state.sessionmaker() as db, db.begin():
        message = await approval_service(fake_request(world), db, "bob").decide(
            outcome.approval_id, "bob", True
        )
    assert "active" in message
    assert (
        len((await world.http().get("/jwks.json")).json()["keys"]) == 2
    )  # old retired, new active

    async with world.app.state.sessionmaker() as db, db.begin():
        with pytest.raises(ApprovalError) as twice:
            await approval_service(fake_request(world), db, "carol").decide(
                outcome.approval_id, "carol", True
            )
    assert twice.value.status == 409  # decided once


async def test_revoked_signing_key_leaves_the_jwks(world: World) -> None:
    c = world.http()
    kid = (await c.get("/jwks.json")).json()["keys"][0]["kid"]
    async with world.app.state.sessionmaker() as db, db.begin():
        svc = approval_service(fake_request(world), db, "alice")
        pending = await svc.submit("keys.revoke", {"kid": kid}, "alice")
    async with world.app.state.sessionmaker() as db, db.begin():
        assert pending.approval_id is not None
        await approval_service(fake_request(world), db, "bob").decide(
            pending.approval_id, "bob", True
        )

    keys = (await c.get("/jwks.json")).json()["keys"]

    assert kid not in {k["kid"] for k in keys} and len(keys) == 1


async def test_audit_chain_verifies_and_detects_tampering(world: World) -> None:
    c, h = world.http(), await admin_headers(world)
    await c.post("/admin/clients", json=CLIENT_BODY, headers=h)
    await c.post("/admin/clients", json={**CLIENT_BODY, "name": "Two"}, headers=h)
    intact = (await c.get("/admin/audit/verify", headers=h)).json()
    async with world.app.state.sessionmaker() as db, db.begin():
        await db.execute(
            update(models.AuditLog).where(models.AuditLog.seq == 1).values(outcome="denied")
        )

    broken = (await c.get("/admin/audit/verify", headers=h)).json()

    assert intact["ok"] is True and intact["rows"] >= 2
    assert broken["ok"] is False and broken["broken_at"] == 1


async def test_audit_details_never_hold_secrets(world: World) -> None:
    from idp.infra.db.repos_admin import AuditRepository  # noqa: PLC0415
    from idp.services.audit import AuditService  # noqa: PLC0415

    async with world.app.state.sessionmaker() as db, db.begin():
        await AuditService(AuditRepository(db)).record(
            "x",
            ("system", "t"),
            details={"password": "p", "client_secret": "s", "refresh_token": "r", "ok": 1},
        )
        row = (await AuditRepository(db).search("x", None, 1, None))[0]

    assert row.details == {"ok": 1}


async def test_deleting_an_app_stops_its_tokens_and_can_be_undone(world: World) -> None:
    c, h = world.http(), await admin_headers(world)
    token = (
        await c.post(
            "/token",
            auth=basic("svc"),
            data={"grant_type": "client_credentials", "resource": "orders-api"},
        )
    ).json()["access_token"]
    preview = await c.delete("/admin/clients/svc?dry_run=true", headers=h)

    deleted = await c.delete("/admin/clients/svc", headers=h)
    after = await c.post(
        "/token",
        auth=basic("svc"),
        data={"grant_type": "client_credentials", "resource": "orders-api"},
    )
    introspect = await c.post("/introspect", auth=basic("orders-svc"), data={"token": token})
    restored = await c.post("/admin/clients/svc/restore", headers=h)

    assert preview.json()["dry_run"] is True
    assert deleted.status_code == 200 and after.status_code == 401
    assert introspect.json() == {"active": False}  # deny:client
    assert restored.status_code == 200


async def test_secret_rotation_keeps_the_old_secret_for_a_grace_period(world: World) -> None:
    c, h = world.http(), await admin_headers(world)
    fresh = (await c.post("/admin/clients/svc/secret/rotate", headers=h)).json()["client_secret"]
    again = await c.post("/admin/clients/svc/secret/rotate", headers=h)
    cc = {"grant_type": "client_credentials", "resource": "orders-api"}

    assert fresh.startswith("idp_cs_") and again.status_code == 409  # one rotation at a time
    assert (await c.post("/token", auth=basic("svc", SECRET), data=cc)).status_code == 200
    assert (await c.post("/token", auth=basic("svc", fresh), data=cc)).status_code == 200


async def test_dynamic_registration_holds_clients_pending_and_guards_management(
    world: World,
) -> None:
    c, h = world.http(), await admin_headers(world)
    meta = {
        "client_name": "Dyn",
        "redirect_uris": ["https://dyn.test/cb"],
        "token_endpoint_auth_method": "none",
        "scope": "orders:read",
    }

    anonymous = await c.post("/oidc/register", json=meta)
    created = await c.post("/oidc/register", json=meta, headers=h)
    reg = created.json()
    uri, auth = (
        f"/oidc/register/{reg['client_id']}",
        {"Authorization": f"Bearer {reg['registration_access_token']}"},
    )

    assert anonymous.status_code == 401 and created.status_code == 201
    assert (await c.get(uri, headers=auth)).status_code == 200
    assert (await c.get(uri, headers={"Authorization": "Bearer nope"})).status_code == 401
    assert (await c.get("/oidc/register/ghost", headers=auth)).status_code == 401  # same answer
    pending = await c.get("/authorize", params={"client_id": reg["client_id"]})
    assert pending.status_code == 400  # not active until an admin approves it
    assert (await c.delete(uri, headers=auth)).status_code == 204


async def make_user(world: World, email: str, admin: bool) -> httpx.AsyncClient:
    async with world.app.state.sessionmaker() as db, db.begin():
        user = await add_user(db, email, PASSWORD)
        if admin:
            await RoleRepository(db).assign(user.id, "admin")
    b = world.http()
    await b.get("/account/login")
    await b.post(
        "/account/login",
        data={"csrf_token": b.cookies.get("csrf"), "email": email, "password": PASSWORD},
    )
    return b


async def test_panel_needs_the_admin_role_and_an_mfa_sign_in(world: World) -> None:
    plain = await make_user(world, "pat@example.test", admin=False)
    password_only = await make_user(world, "ada@example.test", admin=True)
    anonymous = world.http()

    assert (await anonymous.get("/panel")).status_code == 303
    assert (await plain.get("/panel")).status_code == 403
    assert (await password_only.get("/panel")).status_code == 403  # acr is pwd, not mfa
    for path in ("/panel/keys", "/panel/users", "/panel/approvals", "/panel/audit"):
        assert (await plain.get(path)).status_code == 403, path


async def test_panel_state_changes_need_csrf_and_a_fresh_sign_in(world: World) -> None:
    password_only = await make_user(world, "ada@example.test", admin=True)

    forged = await password_only.post("/panel/keys/rotate", data={"csrf_token": "forged"})

    assert forged.status_code in (403, 303)


async def test_cross_origin_form_posts_are_refused(world: World) -> None:
    browser = world.http()
    await browser.get("/account/login")

    response = await browser.post(
        "/account/login",
        data={"csrf_token": browser.cookies.get("csrf"), "email": EMAIL, "password": PASSWORD},
        headers={"Origin": "http://evil.test"},
    )

    assert response.status_code == 403


async def test_admin_plane_is_hidden_from_the_public_host() -> None:
    from idp.middleware import AdminPlaneMiddleware  # noqa: PLC0415

    mw = AdminPlaneMiddleware(None, "admin.idp.test", "10.0.0.0/8")  # type: ignore[arg-type]

    assert mw._allowed("admin.idp.test:8000", "10.1.2.3")
    assert not mw._allowed("idp.test", "10.1.2.3")  # wrong host
    assert not mw._allowed("admin.idp.test", "203.0.113.9")  # wrong network
    assert not mw._allowed("admin.idp.test", "not-an-ip")


async def test_admin_host_without_an_allowlist_is_refused_at_startup() -> None:
    import base64  # noqa: PLC0415
    import os  # noqa: PLC0415

    from idp.config import Settings  # noqa: PLC0415

    with pytest.raises(ValueError, match="ALLOWED_IPS"):
        Settings(
            _env_file=None,  # type: ignore[call-arg]
            issuer="http://idp.test",
            database_url="sqlite+aiosqlite://",
            redis_url="",
            master_key=SecretStr(base64.b64encode(os.urandom(32)).decode()),
            admin_host="admin.idp.test",
        )


_ = (datetime, UTC, re)


async def test_origin_check_follows_fetch_metadata_and_refuses_an_explicit_null(
    world: World,
) -> None:
    def post(headers: dict[str, str]) -> object:
        browser = world.http()
        return browser

    async def attempt(headers: dict[str, str]) -> int:
        browser = world.http()
        await browser.get("/account/login")
        response = await browser.post(
            "/account/login",
            data={"csrf_token": browser.cookies.get("csrf"), "email": EMAIL, "password": PASSWORD},
            headers=headers,
        )
        return response.status_code

    assert (
        await attempt({"Sec-Fetch-Site": "same-origin", "Origin": "null"}) == 303
    )  # Chrome + no-referrer
    assert await attempt({"Sec-Fetch-Site": "cross-site", "Origin": "http://idp.test"}) == 403
    assert await attempt({"Origin": "null"}) == 403  # no Fetch Metadata to vouch for it
    assert await attempt({"Origin": "http://idp.test"}) == 303
    assert await attempt({"Referer": "http://evil.test/page"}) == 403
    assert await attempt({}) == 303  # a non-browser client; the CSRF token still applies
    del post

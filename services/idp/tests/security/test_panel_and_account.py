"""Admin panel with real MFA sessions, and the account security pages."""

import re
from datetime import UTC, datetime, timedelta

import httpx
import pyotp
from idp.infra.db import models
from idp.infra.db.repos_auth import UserRepository
from idp.infra.db.repos_mfa import EmailTokenRepository
from sqlalchemy import select
from world import EMAIL, PASSWORD, World, enrol_and_sign_in_with_mfa

STATUS = re.compile(r'<p role="status">([^<]*)')


def csrf(b: httpx.AsyncClient) -> dict[str, str]:
    return {"csrf_token": b.cookies.get("csrf") or ""}


async def two_admins(world: World) -> tuple[httpx.AsyncClient, httpx.AsyncClient]:
    a, _, _ = await enrol_and_sign_in_with_mfa(world, "ada@example.test", admin=True)
    b, _, _ = await enrol_and_sign_in_with_mfa(world, "bob@example.test", admin=True)
    return a, b


async def test_panel_pages_render_for_an_mfa_admin(world: World) -> None:
    a, _ = await two_admins(world)

    for path in ("/panel", "/panel/apps", "/panel/apps/web", "/panel/sessions", "/panel/audit",
                 "/panel/audit?verify=1", "/panel/users", "/panel/users?q=ada", "/panel/keys",
                 "/panel/policies", "/panel/approvals", "/panel/apps/web/delete"):  # fmt: skip
        assert (await a.get(path)).status_code == 200, path
    assert "Chain intact" in (await a.get("/panel/audit?verify=1")).text
    assert (await a.get("/panel/apps/nope")).status_code == 404


async def test_admin_can_walk_an_app_through_its_states(world: World) -> None:
    a, _ = await two_admins(world)
    async with world.app.state.sessionmaker() as db, db.begin():
        from sqlalchemy import update  # noqa: PLC0415

        await db.execute(
            update(models.Client).where(models.Client.client_id == "web").values(status="pending")
        )

    async def act(action: str) -> httpx.Response:
        return await a.post(f"/panel/apps/web/{action}", data=csrf(a))

    approved = await act("approve")
    suspended = await act("suspend")
    again = await act("suspend")  # not active any more
    resumed = await act("resume")
    unknown = await act("explode")

    assert approved.headers["location"].endswith("notice=approve")
    assert suspended.status_code == 303 and again.status_code == 409
    assert resumed.status_code == 303 and unknown.status_code == 404


async def test_deleting_an_app_asks_first_then_restores(world: World) -> None:
    a, _ = await two_admins(world)

    preview = await a.get("/panel/apps/svc/delete")
    deleted = await a.post("/panel/apps/svc/delete", data=csrf(a))
    page = await a.get("/panel/apps/svc")
    restored = await a.post("/panel/apps/svc/restore", data=csrf(a))

    assert "revokes" in preview.text and "App deleted" in STATUS.search(deleted.text).group(1)  # type: ignore[union-attr]
    assert "Restore" in page.text and restored.status_code == 303


async def test_first_party_app_delete_waits_for_a_second_admin(world: World) -> None:
    a, b = await two_admins(world)

    waiting = await a.post("/panel/apps/web/delete", data=csrf(a))
    queue = await b.get("/panel/approvals")
    approval = re.search(r"/panel/approvals/([0-9a-f-]{36})/approve", queue.text).group(1)  # type: ignore[union-attr]
    own = await a.post(f"/panel/approvals/{approval}/approve", data=csrf(a))
    done = await b.post(f"/panel/approvals/{approval}/approve", data=csrf(b))

    assert "second admin" in STATUS.search(waiting.text).group(1)  # type: ignore[union-attr]
    assert own.status_code == 403 and "App deleted" in STATUS.search(done.text).group(1)  # type: ignore[union-attr]


async def test_rejecting_a_request_does_nothing(world: World) -> None:
    a, b = await two_admins(world)
    await a.post("/panel/keys/rotate", data=csrf(a))
    approval = re.search(
        r"/panel/approvals/([0-9a-f-]{36})/approve", (await b.get("/panel/approvals")).text
    ).group(1)  # type: ignore[union-attr]

    rejected = await b.post(f"/panel/approvals/{approval}/reject", data=csrf(b))
    keys = (await b.get("/jwks.json")).json()["keys"]

    assert "rejected" in STATUS.search(rejected.text).group(1)  # type: ignore[union-attr]
    assert len(keys) == 1


async def test_user_actions_and_exchange_policy_changes_through_the_panel(world: World) -> None:
    a, b = await two_admins(world)
    async with world.app.state.sessionmaker() as db:
        victim = await UserRepository(db).get_by_email(EMAIL)
        assert victim is not None

    locked = await a.post(f"/panel/users/{victim.id}/lock", data=csrf(a))
    unlocked = await a.post(f"/panel/users/{victim.id}/unlock", data=csrf(a))
    signed_out = await a.post(f"/panel/users/{victim.id}/logout", data=csrf(a))
    unknown = await a.post(f"/panel/users/{victim.id}/explode", data=csrf(a))
    request = await a.post("/panel/policies/create", data={**csrf(a), "actor_client_id": "svc",
                           "audience": "notify-api", "scopes": "notify:send", "requires": "orders:read"})  # fmt: skip
    incomplete = await a.post("/panel/policies/create", data={**csrf(a), "actor_client_id": "svc"})
    approval = re.search(
        r"/panel/approvals/([0-9a-f-]{36})/approve", (await b.get("/panel/approvals")).text
    ).group(1)  # type: ignore[union-attr]
    await b.post(f"/panel/approvals/{approval}/approve", data=csrf(b))
    listed = await a.get("/panel/policies")
    removal = await a.post(
        "/panel/policies/delete",
        data={**csrf(a), "actor_client_id": "svc", "audience": "notify-api"},
    )

    assert "locked" in STATUS.search(locked.text).group(1).lower()  # type: ignore[union-attr]
    assert unlocked.status_code == signed_out.status_code == 200 and unknown.status_code == 404
    assert "second admin" in STATUS.search(request.text).group(1) and incomplete.status_code == 400  # type: ignore[union-attr]
    assert "notify-api" in listed.text and "second admin" in STATUS.search(removal.text).group(1)  # type: ignore[union-attr]


async def test_secret_rotation_shows_the_new_secret_once(world: World) -> None:
    a, _ = await two_admins(world)

    page = await a.post("/panel/apps/svc/rotate-secret", data=csrf(a))
    second = await a.post("/panel/apps/svc/rotate-secret", data=csrf(a))

    assert "idp_cs_" in page.text and second.status_code == 409


async def test_panel_sessions_page_can_end_a_session(world: World) -> None:
    a, _ = await two_admins(world)
    page = await a.get("/panel/sessions")
    sid = re.search(r'name="sid" value="([^"]+)"', page.text).group(1)  # type: ignore[union-attr]

    ended = await a.post("/panel/sessions/revoke", data={**csrf(a), "sid": sid})

    assert ended.status_code == 303


async def test_authenticator_can_be_removed_with_the_password_and_recovery_codes_renewed(
    world: World,
) -> None:
    b, secret, codes = await enrol_and_sign_in_with_mfa(world, "mia@example.test")
    again = await b.post("/account/totp/start", data=csrf(b))
    renewed = await b.post("/account/recovery/regenerate", data={**csrf(b), "password": PASSWORD})
    bad = await b.post("/account/totp/disable", data={**csrf(b), "password": "wrong-password-xx"})
    removed = await b.post("/account/totp/disable", data={**csrf(b), "password": PASSWORD})
    page = await b.get("/account/security")

    assert again.headers["location"].endswith("totp-exists")  # cannot swap while active
    assert len(re.findall(r"<code>[0-9a-f-]{23}</code>", renewed.text)) == 10
    assert bad.headers["location"].endswith("wrong-password")
    assert (
        removed.headers["location"].endswith("totp-disabled")
        and "Set up authenticator" in page.text
    )
    assert pyotp.TOTP(secret).now() and codes


async def test_email_verification_link_confirms_once_and_resend_is_limited(world: World) -> None:
    b = world.http()
    await b.get("/account/login")
    await b.post("/account/login", data={**csrf(b), "email": EMAIL, "password": PASSWORD})
    async with world.app.state.sessionmaker() as db, db.begin():
        user = await UserRepository(db).get_by_email(EMAIL)
        assert user is not None
        await EmailTokenRepository(db).add(
            user.id, "verify", "vt-1", datetime.now(UTC) + timedelta(hours=1)
        )

    page = await b.get("/verify-email?token=vt-1")
    done = await b.post("/verify-email", data={**csrf(b), "token": "vt-1"})
    replay = await b.post("/verify-email", data={**csrf(b), "token": "vt-1"})
    resent = [await b.post("/account/verify/resend", data=csrf(b)) for _ in range(4)]

    assert "Confirm email" in page.text and "verified" in done.text and replay.status_code == 400
    assert all(r.status_code == 303 for r in resent)
    async with world.app.state.sessionmaker() as db:
        assert (await db.execute(select(models.User.email_verified))).scalar_one() is True


async def test_an_expired_or_wrong_email_token_is_refused(world: World) -> None:
    b = world.http()
    await b.get("/forgot")

    wrong = await b.post("/verify-email", data={**csrf(b), "token": "nope"})
    reset = await b.post(
        "/reset", data={**csrf(b), "token": "nope", "password": "a-long-enough-password"}
    )

    assert wrong.status_code == 400 and reset.status_code == 400

"""Dev demo data for the admin panel: an admin with two-step verification, users, apps in each
state, live sessions, approvals and audit entries. Dev only, idempotent (skips if the admin exists).

Usage: IDP_MASTER_KEY=... IDP_DATABASE_URL=... python deploy/scripts/seed_demo.py
The admin password and authenticator secret go to .dev/admin-login.txt (mode 0600) and are printed
once. `make admin-code` prints the current six-digit code. Never run this against production data.
"""

import asyncio
import os
import secrets
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pyotp
from idp.bootstrap import add_client, add_user, ensure_oidc_resource
from idp.config import get_settings
from idp.domain.entities import ACR_MFA, ACR_PWD, AUTH_NONE, GRANT_AUTHORIZATION_CODE
from idp.infra.crypto.keystore import seal
from idp.infra.db import models
from idp.infra.db.repos_admin import (
    ApprovalRepository,
    AuditRepository,
    RoleRepository,
    UserAdminRepository,
)
from idp.infra.db.repos_auth import SessionRepository, UserRepository
from idp.infra.db.repos_mfa import TotpRepository
from idp.infra.db.session import create_all, create_engine, create_sessionmaker
from idp.services.audit import AuditService
from sqlalchemy import select

ADMIN_EMAIL, OPS_EMAIL = "admin@example.test", "ops@example.test"
LOGIN_FILE = Path(".dev/admin-login.txt")
TOTP_PERIOD = 30
SESSION_LIFETIME, SESSION_IDLE = timedelta(hours=8), timedelta(hours=1)
CHROME_MAC = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/537.36 Chrome/126.0 Safari/537.36"
)
SAFARI_IOS = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 "
    "Version/17.5 Mobile Safari/604.1"
)
FIREFOX_WIN = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:127.0) Gecko/20100101 Firefox/127.0"
# (email, display name, verified, status)
PEOPLE = (
    ("maria.garcia@example.test", "Maria Garcia", True, "active"),
    ("li.wei@example.test", "Li Wei", True, "active"),
    ("noah.kim@example.test", "Noah Kim", False, "active"),
    ("sara.okafor@example.test", "Sara Okafor", True, "locked"),
    ("tom.nguyen@example.test", "Tom Nguyen", True, "active"),
    ("priya.patel@example.test", "Priya Patel", True, "active"),
)
# (client_id, name, status)
APPS = (
    ("acme-analytics", "Acme Analytics", "pending"),
    ("partner-portal", "Partner Portal", "pending"),
    ("legacy-reports", "Legacy Reports", "suspended"),
)


async def _person(session, email, name, verified, status, password=None):  # type: ignore[no-untyped-def]
    user = await add_user(session, email, password or secrets.token_urlsafe(18), name)
    if verified:
        await UserRepository(session).mark_email_verified(user.id)
    if status != "active":
        await UserAdminRepository(session).set_status(user.id, status)
    return user


def _write_login_file(text: str) -> None:
    LOGIN_FILE.parent.mkdir(exist_ok=True)
    LOGIN_FILE.touch(mode=0o600)
    LOGIN_FILE.write_text(text)


async def _admin(session, master_key: bytes):  # type: ignore[no-untyped-def]
    password, secret = secrets.token_urlsafe(18), pyotp.random_base32()
    user = await _person(session, ADMIN_EMAIL, "Ada Admin", True, "active", password)
    await RoleRepository(session).assign(user.id, "admin")
    totp = TotpRepository(session)
    await totp.replace_pending(user.id, seal(master_key, secret.encode(), str(user.id).encode()))
    await totp.confirm(user.id, int(time.time()) // TOTP_PERIOD - 3, datetime.now(UTC))
    _write_login_file(f"email={ADMIN_EMAIL}\npassword={password}\ntotp_secret={secret}\n")
    print(f"admin {ADMIN_EMAIL}: password and authenticator secret in {LOGIN_FILE}")  # noqa: T201
    print("  run `make admin-code` for the current six-digit code")  # noqa: T201
    return user


async def _apps(session) -> None:  # type: ignore[no-untyped-def]
    for client_id, name, status in APPS:
        await add_client(
            session,
            client_id,
            ["openid", "profile", "orders:read"],
            auth_method=AUTH_NONE,
            grant_types=(GRANT_AUTHORIZATION_CODE,),
            redirect_uris=(f"https://{client_id}.example.test/callback",),
            status=status,
            name=name,
        )


async def _sessions(session, users: dict[str, object]) -> None:  # type: ignore[no-untyped-def]
    now = datetime.now(UTC)
    rows = (
        (ADMIN_EMAIL, CHROME_MAC, "203.0.113.10", ACR_MFA, 1),
        ("maria.garcia@example.test", SAFARI_IOS, "198.51.100.23", ACR_PWD, 12),
        ("li.wei@example.test", FIREFOX_WIN, "192.0.2.77", ACR_PWD, 47),
        ("tom.nguyen@example.test", CHROME_MAC, "198.51.100.88", ACR_MFA, 5),
        ("priya.patel@example.test", SAFARI_IOS, "203.0.113.54", ACR_PWD, 130),
    )
    repo = SessionRepository(session)
    for email, agent, ip, acr, minutes_ago in rows:
        amr = ("pwd", "otp") if acr == ACR_MFA else ("pwd",)
        await repo.create(
            users[email].id,  # type: ignore[attr-defined]
            secrets.token_urlsafe(32),
            now - timedelta(minutes=minutes_ago),
            SESSION_LIFETIME,
            SESSION_IDLE + timedelta(minutes=minutes_ago),
            ip,
            agent,
            amr,
            acr,
        )


async def _approvals(session, ops_id: str, admin_id: str) -> None:  # type: ignore[no-untyped-def]
    repo = ApprovalRepository(session)
    soon, now = datetime.now(UTC) + timedelta(hours=20), datetime.now(UTC)
    await repo.create("keys.rotate", {}, ops_id, soon)
    await repo.create("user.mfa_reset", {"user_id": "demo-user"}, ops_id, soon)
    await repo.create("exchange_policy.create", {"actor_client_id": "demo-web"}, admin_id, soon)
    done = await repo.create("user.unlock", {"user_id": "demo-user"}, ops_id, soon)
    await repo.decide(done.id, "approved", admin_id, now)


async def _audit(session, admin_id: str, users: dict[str, object]) -> None:  # type: ignore[no-untyped-def]
    audit = AuditService(AuditRepository(session))
    maria = str(users["maria.garcia@example.test"].id)  # type: ignore[attr-defined]
    sara = str(users["sara.okafor@example.test"].id)  # type: ignore[attr-defined]
    events = (
        ("login.success", ("user", maria), "success", ("user", maria)),
        ("login.success", ("user", admin_id), "success", ("user", admin_id)),
        ("login.failure", ("user", sara), "failure", ("user", sara)),
        ("login.failure", ("user", sara), "failure", ("user", sara)),
        ("user.lock", ("admin", admin_id), "success", ("user", sara)),
        ("client.approve", ("admin", admin_id), "success", ("client", "demo-web")),
        ("client.suspend", ("admin", admin_id), "success", ("client", "legacy-reports")),
        ("keys.rotate", ("admin", admin_id), "success", ("key", "demo")),
        ("exchange_policy.create", ("admin", admin_id), "success", ("policy", "orders-api-svc")),
        ("token.refresh_reuse", ("system", "idp"), "denied", ("user", maria)),
    )
    for action, actor, outcome, target in events:
        await audit.record(action, actor, outcome, target=target)


async def main() -> None:
    settings = get_settings()
    engine = create_engine(os.environ.get("IDP_DATABASE_URL", settings.database_url))
    if settings.is_lite:
        await create_all(engine)
    async with create_sessionmaker(engine)() as session, session.begin():
        exists = (
            await session.execute(select(models.User.id).where(models.User.email == ADMIN_EMAIL))
        ).first()
        if exists is not None:
            await engine.dispose()
            return
        await ensure_oidc_resource(session)
        admin = await _admin(session, settings.master_key_bytes)
        ops = await _person(session, OPS_EMAIL, "Olu Ops", True, "active")
        await RoleRepository(session).assign(ops.id, "admin")
        users = {ADMIN_EMAIL: admin}
        for email, name, verified, status in PEOPLE:
            users[email] = await _person(session, email, name, verified, status)
        await _apps(session)
        await _sessions(session, users)
        await _approvals(session, str(ops.id), str(admin.id))
        await _audit(session, str(admin.id), users)
    await engine.dispose()


if __name__ == "__main__":
    asyncio.run(main())

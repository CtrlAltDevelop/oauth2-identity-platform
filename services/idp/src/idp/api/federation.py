"""Upstream sign-in routes: /login/upstream, its callback, and linking from an account."""

from typing import Annotated

import structlog
from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from idp.api.account import signed_in_user
from idp.api.deps import audit_service, get_session, webhook_service
from idp.api.web_common import client_ip, current_session, error_page, finish_login, pending
from idp.domain.entities import ACR_PWD, DEFAULT_TENANT
from idp.infra.db import models
from idp.infra.db.repos_auth import UserRepository
from idp.infra.metrics import LOGINS
from idp.services.federation import FederationError, FederationService, UpstreamConfig
from idp.web.support import clear_cookie, get_cookie, render, see_other, set_cookie

log = structlog.get_logger()
router = APIRouter()
Db = Annotated[AsyncSession, Depends(get_session)]
STATE_COOKIE = "up"
STATE_COOKIE_TTL = 600
WINDOW = 60
EXISTING = (
    "That e-mail already has an account here. Sign in with your password, then link "
    "{name} from your account page."
)


def service(request: Request) -> FederationService | None:
    state = request.app.state
    s = state.settings
    cfg = UpstreamConfig(
        s.upstream_issuer,
        s.upstream_client_id,
        s.upstream_client_secret.get_secret_value(),
        s.upstream_name,
    )
    if not cfg.enabled:
        return None
    return FederationService(
        cfg,
        state.challenges,
        f"{s.issuer}/login/upstream/callback",
        getattr(state, "upstream_transport", None),
    )


async def _begin(request: Request, link_user: str | None, account: bool) -> Response:
    svc = service(request)
    if svc is None:
        return Response(status_code=404)
    limiter = request.app.state.rate_limiter
    if not await limiter.allow(f"upstream:{client_ip(request)}", 20, WINDOW):
        return error_page(request, "Too many attempts. Wait a minute.", 429)
    try:
        url, state = await svc.start(link_user, account)
    except Exception:  # discovery failure must not leak details
        log.exception("upstream.start_failed")
        return error_page(request, "That sign-in option is unavailable right now.", 502)
    response = see_other(url)
    set_cookie(response, request.app.state.settings, STATE_COOKIE, state, max_age=STATE_COOKIE_TTL)
    return response


@router.get("/login/upstream")
async def login_upstream(request: Request, db: Db) -> Response:
    _, _, view = await pending(request, db)
    return await _begin(request, None, account=view is None)


@router.get("/account/upstream/link")
async def link_upstream(request: Request, db: Db) -> Response:
    user = await signed_in_user(request, db)
    if user is None:
        return see_other("/account/login")
    return await _begin(request, str(user.id), account=True)


@router.get("/login/upstream/callback")
async def callback(request: Request, db: Db) -> Response:
    svc = service(request)
    state, code = request.query_params.get("state", ""), request.query_params.get("code", "")
    bound = get_cookie(request, STATE_COOKIE)
    if svc is None or not code or not state or bound != state or "error" in request.query_params:
        return error_page(request, "That sign-in did not complete. Try again.")
    try:
        login = await svc.finish(state, code)
    except FederationError as exc:
        log.warning("upstream.rejected", reason=str(exc))
        return error_page(request, "That sign-in did not complete. Try again.")
    provider = request.app.state.settings.upstream_issuer
    response = await _complete(request, db, provider, login)
    clear_cookie(response, request.app.state.settings, STATE_COOKIE)
    return response


async def _complete(request: Request, db: AsyncSession, provider: str, login) -> Response:  # type: ignore[no-untyped-def]
    users = UserRepository(db)
    identity = (
        await db.execute(
            select(models.ExternalIdentity).where(
                models.ExternalIdentity.provider == provider,
                models.ExternalIdentity.subject == login.subject,
            )
        )
    ).scalar_one_or_none()
    if login.link_user:  # linking: only into the account that is signed in right now
        me = await signed_in_user(request, db)
        if me is None or str(me.id) != login.link_user or identity is not None:
            return error_page(request, "That account could not be linked.", 409)
        db.add(models.ExternalIdentity(provider=provider, subject=login.subject, user_id=me.id))
        await audit_service(request, db).record("identity.linked", ("user", str(me.id)))
        return see_other("/account/security?notice=linked")
    _, _, view = await pending(request, db)
    tenant = view.client.tenant_id if view is not None else DEFAULT_TENANT
    if identity is not None:
        user = await users.get_by_id(identity.user_id)
    elif await users.get_by_email(login.email) is not None:
        # never adopt an existing account by e-mail match: tell the owner instead
        await request.app.state.mailer.send(
            login.email,
            "A sign-in with another provider was refused",
            f"Someone tried to sign in with {request.app.state.settings.upstream_name}. "
            "To use it, sign in with your password and link it from your account page.",
        )
        return error_page(
            request, EXISTING.format(name=request.app.state.settings.upstream_name), 409
        )
    else:
        user = await users.create(
            login.email, login.name or login.email.split("@")[0], None, tenant
        )
        if user is not None:
            await users.mark_email_verified(user.id)
            db.add(
                models.ExternalIdentity(provider=provider, subject=login.subject, user_id=user.id)
            )
            await webhook_service(request, db).emit("user.created", {"user_id": str(user.id)})
    if user is None or not user.is_active or user.tenant_id != tenant:
        LOGINS.labels("failure").inc()
        return error_page(request, "That sign-in did not complete. Try again.")
    await audit_service(request, db).record("login.federated", ("user", str(user.id)))
    return await finish_login(request, db, user.id, (("fed",), ACR_PWD), account=login.account)


_ = current_session, render

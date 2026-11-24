"""HTML flow: /authorize, client-ID entry, register, login, consent (spec §10.1, §32)."""

from typing import Annotated

import structlog
from fastapi import APIRouter, Depends, Request
from fastapi.responses import HTMLResponse, Response
from sqlalchemy.ext.asyncio import AsyncSession

from idp.api.deps import (
    account_mail_service,
    audit_service,
    authorize_service,
    get_session,
    mfa_service,
    webhook_service,
)
from idp.api.web_common import (
    begin_mfa,
    client_ip,
    current_session,
    error_page,
    finish_login,
    leave,
    pending,
    respond,
    risk_gate,
    users_service,
)
from idp.domain.entities import ACR_PWD
from idp.infra.crypto.hashing import hash_identifier
from idp.infra.db.repositories import ClientRepository
from idp.infra.metrics import LOGINS
from idp.services.authorize import (
    AuthorizationPageError,
    AuthorizationRedirectError,
    build_redirect,
)
from idp.services.users import AddressTaken, RegistrationError, normalise_email
from idp.web.support import AUTH_REQ_COOKIE, read_form, render, see_other, set_cookie

log = structlog.get_logger()
router = APIRouter()
Db = Annotated[AsyncSession, Depends(get_session)]
ENTRY_RATE_LIMIT = 20  # client-ID lookups per IP per minute
LOGIN_IP_RATE_LIMIT = 30  # password attempts per IP per minute
WINDOW = 60
ENTRY_MESSAGE = "We can't open that app from here."


@router.get("/authorize")
async def authorize(request: Request, db: Db) -> Response:
    service = authorize_service(request, db)
    settings = request.app.state.settings
    try:
        handle = await service.begin(request.query_params.multi_items())
    except AuthorizationPageError as exc:
        return error_page(request, str(exc))
    except AuthorizationRedirectError as exc:
        return leave(request, service.error_redirect_url(exc), form=False, clear=False)
    session = await current_session(request, db)
    response = await respond(request, service, handle, session, form=False)
    set_cookie(response, settings, AUTH_REQ_COOKIE, handle, max_age=settings.auth_request_ttl)
    return response


@router.get("/", response_class=HTMLResponse)
async def entry(request: Request) -> Response:
    return render(request, "entry.html")


@router.post("/")
async def entry_lookup(request: Request, db: Db) -> Response:
    form = await read_form(request)
    if form is None:
        return error_page(request, "The form expired. Reload the page and try again.", 403)
    state = request.app.state
    if not await state.rate_limiter.allow(f"entry:{client_ip(request)}", ENTRY_RATE_LIMIT, WINDOW):
        return render(request, "entry.html", {"message": "Too many attempts. Wait a minute."}, 429)
    client = await ClientRepository(db).get_by_client_id(form.get("client_id", "").strip()[:128])
    if client is None or not client.is_active or not client.initiate_login_uri:
        return render(request, "entry.html", {"message": ENTRY_MESSAGE})  # identical for all cases
    launch = build_redirect(client.initiate_login_uri, {"iss": state.settings.issuer})
    return render(request, "entry.html", {"client": client, "launch_url": launch})


@router.get("/register", response_class=HTMLResponse)
async def register_page(request: Request) -> Response:
    return render(request, "register.html")


@router.post("/register")
async def register(request: Request, db: Db) -> Response:
    form = await read_form(request)
    if form is None:
        return error_page(request, "The form expired. Reload the page and try again.", 403)
    if not await request.app.state.rate_limiter.allow(f"register:{client_ip(request)}", 10, 3600):
        return render(request, "register.html", {"error": "Too many attempts. Try later."}, 429)
    try:
        user = await users_service(request, db).register(
            form.get("email", ""), form.get("password", ""), form.get("display_name", "")
        )
        await account_mail_service(request, db).send_verification(user)
        await webhook_service(request, db).emit("user.created", {"user_id": str(user.id)})
    except AddressTaken as taken:
        await account_mail_service(request, db).send_already_registered(taken.email)
    except RegistrationError as exc:
        context = {
            "error": str(exc),
            "email": form.get("email", ""),
            "display_name": form.get("display_name", ""),
        }
        return render(request, "register.html", context, 400)
    return see_other("/login")


@router.get("/login")
async def login_page(request: Request, db: Db) -> Response:
    _, _, view = await pending(request, db)
    if view is None:
        return see_other("/")
    return render(
        request, "login_identifier.html", {"client": view.client, "email": view.login_email}
    )


@router.post("/login")
async def login_identifier(request: Request, db: Db) -> Response:
    handle, service, view = await pending(request, db)
    form = await read_form(request)
    if form is None:
        return error_page(request, "The form expired. Reload the page and try again.", 403)
    if view is None or service is None or handle is None:
        return see_other("/")
    email = normalise_email(form.get("email", ""), not request.app.state.settings.is_https)
    if email is None:
        return render(
            request,
            "login_identifier.html",
            {"client": view.client, "email": form.get("email")},
            400,
        )
    await service.set_login_email(handle, email)  # always continue: no account enumeration
    return see_other("/login/password")


@router.get("/login/password")
async def password_page(request: Request, db: Db) -> Response:
    _, _, view = await pending(request, db)
    if view is None:
        return see_other("/")
    if not view.login_email:
        return see_other("/login")
    return render(
        request, "login_password.html", {"client": view.client, "email": view.login_email}
    )


@router.post("/login/password")
async def password_submit(request: Request, db: Db) -> Response:
    handle, service, view = await pending(request, db)
    form = await read_form(request)
    if form is None:
        return error_page(request, "The form expired. Reload the page and try again.", 403)
    if view is None or service is None or handle is None or not view.login_email:
        return see_other("/")
    state, ip = request.app.state, client_ip(request)
    limit = state.settings.login_rate_limit_per_minute
    if not (
        await state.rate_limiter.allow(f"login:{view.login_email}:{ip}", limit, WINDOW)
        and await state.rate_limiter.allow(f"login-ip:{ip}", LOGIN_IP_RATE_LIMIT, WINDOW)
    ):
        context = {
            "client": view.client,
            "email": view.login_email,
            "error": "Too many attempts. Wait a minute.",
        }
        return render(request, "login_password.html", context, 429)
    user = await users_service(request, db).authenticate(view.login_email, form.get("password", ""))
    if user is not None and user.tenant_id != view.client.tenant_id:
        # a user of another tenant is simply "not a user here": same answer as a wrong password
        await audit_service(request, db).record(
            "login.tenant_mismatch",
            ("user", str(user.id)),
            "denied",
            client_id=view.client.client_id,
        )
        user = None
    if user is None:
        log.warning("login.failed", ip=ip)
        LOGINS.labels("failure").inc()
        await audit_service(request, db).record(
            "login.failed",
            ("email", hash_identifier(view.login_email)),
            "failure",
            client_id=view.client.client_id,
        )
        context = {
            "client": view.client,
            "email": view.login_email,
            "error": "Incorrect email or password.",
        }
        return render(request, "login_password.html", context, 401)
    has_factor = await mfa_service(request, db).has_second_factor(user.id)
    if has_factor:
        return await begin_mfa(request, user.id, account=False)
    risky = await risk_gate(request, db, user, has_factor=False)
    if risky is not None:
        context = {"client": view.client, "email": view.login_email, "error": risky}
        return render(request, "login_password.html", context, 401)
    return await finish_login(request, db, user.id, (("pwd",), ACR_PWD))


@router.get("/login/continue")
async def login_continue(request: Request, db: Db) -> Response:
    """Where a passkey sign-in (fetch) hands the browser back to the authorization flow."""
    handle, service, view = await pending(request, db)
    session = await current_session(request, db)
    if view is None or service is None or handle is None or session is None:
        return see_other("/")
    return await respond(request, service, handle, session, form=False)


@router.get("/consent")
async def consent_page(request: Request, db: Db) -> Response:
    _, _, view = await pending(request, db)
    if view is None:
        return see_other("/")
    if await current_session(request, db) is None:
        return see_other("/login")
    details = view.params.get("authorization_details") or []
    context = {"client": view.client, "scopes": view.scopes, "details": details}
    return render(request, "consent.html", context)


@router.post("/consent")
async def consent_submit(request: Request, db: Db) -> Response:
    handle, service, view = await pending(request, db)
    form = await read_form(request)
    if form is None:
        return error_page(request, "The form expired. Reload the page and try again.", 403)
    session = await current_session(request, db)
    if view is None or service is None or handle is None or session is None:
        return see_other("/")
    approved = form.get("decision") == "allow"
    await audit_service(request, db).record(
        "consent.granted" if approved else "consent.denied",
        ("user", str(session.user_id)),
        target=("client", view.client.client_id),
        client_id=view.client.client_id,
        session_id=session.id,
        details={"scopes": view.scopes},
    )
    try:
        await service.record_consent(handle, session, approved=approved)
    except AuthorizationPageError as exc:
        return error_page(request, str(exc))
    except AuthorizationRedirectError as exc:
        return leave(request, service.error_redirect_url(exc), form=True, clear=True)
    return await respond(request, service, handle, session, form=True)

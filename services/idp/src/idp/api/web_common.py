"""Helpers shared by the HTML login, MFA and account routes (spec §10.8, §32)."""

import json
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID

from fastapi import Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from sqlalchemy.ext.asyncio import AsyncSession

from idp.api.deps import audit_service, authorize_service, session_repository, session_service
from idp.domain.entities import ACR_PWD, SsoSession, User
from idp.infra.db.repos_auth import UserRepository
from idp.infra.db.repos_mfa import PasskeyRepository
from idp.infra.metrics import LOGINS
from idp.services.anomaly import alert_if_new_device
from idp.services.authorize import (
    AuthorizationPageError,
    AuthorizationRedirectError,
    AuthorizeService,
    Step,
)
from idp.services.risk import assess
from idp.services.users import UserService
from idp.web.support import (
    AUTH_REQ_COOKIE,
    SID_COOKIE,
    clear_cookie,
    get_cookie,
    leave_via_page,
    render,
    see_other,
    set_cookie,
)

SESSION_SECRET_BYTES = 32
MFA_COOKIE = "mfa"
MFA_TTL = 300
MFA_MAX_ATTEMPTS = 5
ACCOUNT_HOME = "/account/security"
NEXT_COOKIE = "next"
OFFER_COOKIE = "offer"  # "flow" or "account": where to go once the passkey offer is answered
SKIP_COOKIE = "passkey_skip"
OFFER_TTL = 600
SKIP_TTL = 30 * 24 * 3600  # a skipped offer is not repeated for 30 days
ALLOWED_NEXT = frozenset({"/device"})  # where /account/login may send people back to


def users_service(request: Request, db: AsyncSession) -> UserService:
    return UserService(UserRepository(db), not request.app.state.settings.is_https)


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def error_page(request: Request, message: str, status: int = 400) -> HTMLResponse:
    return render(request, "error.html", {"message": message}, status)


async def current_session(request: Request, db: AsyncSession) -> SsoSession | None:
    secret = get_cookie(request, SID_COOKIE)
    if not secret:
        return None
    settings = request.app.state.settings
    return await session_repository(db).get_valid(
        secret, datetime.now(UTC), timedelta(seconds=settings.session_idle)
    )


async def respond(
    request: Request,
    service: AuthorizeService,
    handle: str,
    session: SsoSession | None,
    *,
    form: bool,
) -> Response:
    """Turn the next authorization step into a response."""
    settings = request.app.state.settings
    try:
        step: Step
        step, _ = await service.next_step(handle, session)
    except AuthorizationPageError as exc:
        response: Response = error_page(request, str(exc))
        clear_cookie(response, settings, AUTH_REQ_COOKIE)
        return response
    except AuthorizationRedirectError as exc:
        return leave(request, service.error_redirect_url(exc), form=form, clear=True)
    if step.kind == "login":
        return see_other("/login")
    if step.kind == "consent":
        return see_other("/consent")
    return leave(request, step.url or "/", form=form, clear=True)


def leave(request: Request, url: str, *, form: bool, clear: bool) -> Response:
    response: Response = (
        leave_via_page(request, url)
        if form
        else RedirectResponse(url, status_code=302, headers={"Cache-Control": "no-store"})
    )
    if clear:
        clear_cookie(response, request.app.state.settings, AUTH_REQ_COOKIE)
    return response


async def pending(request: Request, db: AsyncSession):  # type: ignore[no-untyped-def]
    handle = get_cookie(request, AUTH_REQ_COOKIE)
    if not handle:
        return None, None, None
    service = authorize_service(request, db)
    return handle, service, await service.pending_view(handle)


async def start_session(
    request: Request,
    db: AsyncSession,
    user_id: UUID,
    amr: tuple[str, ...] = ("pwd",),
    acr: str = ACR_PWD,
) -> tuple[SsoSession, str]:
    """New sid on every login (no fixation); an older session in this browser is revoked."""
    settings = request.app.state.settings
    repo = session_repository(db)
    previous = await current_session(request, db)
    now = datetime.now(UTC)
    if previous is not None:
        # replacing a session ends it for real: its tokens and refresh families die with it
        await session_service(request, db).end(previous.id, "replaced", ("user", str(user_id)))
    secret = secrets.token_urlsafe(SESSION_SECRET_BYTES)
    created = await repo.create(
        user_id,
        secret,
        now,
        timedelta(seconds=settings.session_lifetime),
        timedelta(seconds=settings.session_idle),
        client_ip(request),
        request.headers.get("user-agent"),
        amr,
        acr,
    )
    return created, secret


@dataclass(frozen=True)
class MfaPending:
    """Password was right; the second factor is still owed. Lives server-side for 5 minutes."""

    user_id: UUID
    attempts: int
    account: bool  # signing in to /account rather than to a client


def _mfa_key(request: Request) -> str | None:
    cid = get_cookie(request, MFA_COOKIE)
    return f"mfa:pending:{cid}" if cid else None


async def begin_mfa(request: Request, user_id: UUID, *, account: bool) -> Response:
    cid = secrets.token_urlsafe(24)
    body = json.dumps({"uid": str(user_id), "n": 0, "acct": account}).encode()
    await request.app.state.challenges.put(f"mfa:pending:{cid}", body, MFA_TTL)
    response = see_other("/login/mfa")
    set_cookie(response, request.app.state.settings, MFA_COOKIE, cid, max_age=MFA_TTL)
    return response


async def load_mfa(request: Request) -> MfaPending | None:
    key = _mfa_key(request)
    raw = await request.app.state.challenges.get(key) if key else None
    if raw is None:
        return None
    data = json.loads(raw)
    return MfaPending(UUID(data["uid"]), int(data["n"]), bool(data["acct"]))


async def note_mfa_failure(request: Request, pending: MfaPending) -> bool:
    """Counts the miss; False once the attempts are used up (the user must start over)."""
    key = _mfa_key(request)
    if key is None:
        return False
    challenges = request.app.state.challenges
    attempts = pending.attempts + 1
    await challenges.pop(key)
    if attempts >= MFA_MAX_ATTEMPTS:
        return False
    body = json.dumps({"uid": str(pending.user_id), "n": attempts, "acct": pending.account})
    await challenges.put(key, body.encode(), MFA_TTL)
    return True


async def clear_mfa(request: Request, response: Response) -> None:
    key = _mfa_key(request)
    if key:
        await request.app.state.challenges.pop(key)
    clear_cookie(response, request.app.state.settings, MFA_COOKIE)


async def finish_login(
    request: Request,
    db: AsyncSession,
    user_id: UUID,
    methods: tuple[tuple[str, ...], str],
    *,
    account: bool = False,
    as_json: bool = False,
) -> Response:
    """Create the session and send the user on: to the client's flow, or to their account."""
    amr, acr = methods
    LOGINS.labels("success").inc()
    await UserRepository(db).record_success(user_id)
    await _note_sign_in(request, db, user_id, amr)
    session, secret = await start_session(request, db, user_id, amr, acr)
    handle, service, view = await pending(request, db)
    offer = await passkey_offer_due(request, db, user_id, amr, as_json)
    response: Response
    if account or view is None or service is None or handle is None:
        wanted = get_cookie(request, NEXT_COOKIE)
        target = wanted if wanted in ALLOWED_NEXT else ACCOUNT_HOME
        response = JSONResponse({"next": target}) if as_json else see_other(target)
        if offer:
            response = _offer_redirect(request, "account")
    elif offer:
        await service.mark_done(handle, "login_done")
        response = _offer_redirect(request, "flow")
    elif as_json:
        await service.mark_done(handle, "login_done")
        response = JSONResponse({"next": "/login/continue"})
    else:
        await service.mark_done(handle, "login_done")
        response = await respond(request, service, handle, session, form=True)
    set_cookie(response, request.app.state.settings, SID_COOKIE, secret)
    if not offer:  # with an offer pending, its continuation still needs NEXT
        clear_cookie(response, request.app.state.settings, NEXT_COOKIE)
    await clear_mfa(request, response)
    return response


def _offer_redirect(request: Request, where: str) -> Response:
    response = see_other("/passkey-offer")
    set_cookie(response, request.app.state.settings, OFFER_COOKIE, where, max_age=OFFER_TTL)
    return response


async def passkey_offer_due(
    request: Request, db: AsyncSession, user_id: UUID, amr: tuple[str, ...], as_json: bool
) -> bool:
    """Only after a password sign-in, only when enabled, once per skip, never for passkey owners."""
    if as_json or not request.app.state.settings.passkey_prompt or "pwd" not in amr:
        return False
    if get_cookie(request, SKIP_COOKIE):
        return False
    return not await PasskeyRepository(db).list_for_user(user_id)


async def _note_sign_in(
    request: Request, db: AsyncSession, user_id: UUID, amr: tuple[str, ...]
) -> None:
    """Audit the sign-in and warn the owner about a device we have not seen before."""
    state = request.app.state
    user = await UserRepository(db).get_by_id(user_id)
    if user is not None:
        await alert_if_new_device(
            session_repository(db),
            state.mailer,
            user,
            client_ip(request),
            request.headers.get("user-agent"),
        )
    await audit_service(request, db).record(
        "login.success", ("user", str(user_id)), details={"amr": list(amr)}
    )


async def risk_gate(
    request: Request, db: AsyncSession, user: User, *, has_factor: bool
) -> str | None:
    """None to continue, or the (deliberately vague) message when risk blocks this sign-in."""
    threshold = request.app.state.settings.risk_block_score
    sessions = session_repository(db)
    unknown = await sessions.has_any(user.id) and not await sessions.device_known(
        user.id, client_ip(request), request.headers.get("user-agent")
    )
    risk = assess(unknown, user.failed_login_count)
    if not risk.blocks(threshold, has_factor):
        return None
    await audit_service(request, db).record(
        "login.risk_blocked", ("user", str(user.id)), "denied",
        details={"score": risk.score, "reasons": list(risk.reasons)},
    )  # fmt: skip
    await request.app.state.mailer.send(
        user.email,
        "We blocked a sign-in",
        "A sign-in from a device we do not know, after several wrong passwords, was blocked. "
        f"If it was you, reset your password at {request.app.state.settings.issuer}/forgot "
        "or use a device you have signed in from before.",
    )
    return "Incorrect email or password."

"""Admin Panel v1 (spec §31, stage B): dashboard, apps, sessions, audit. Server-rendered.

Access: a live SSO session of a user holding the `admin` role who signed in with MFA.
Destructive actions additionally need a sign-in within the last 5 minutes (step-up, §29.1).
"""

from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from sqlalchemy.ext.asyncio import AsyncSession

from idp.api.deps import audit_service, get_session, role_repository, session_service
from idp.api.session_pages import device_label
from idp.api.web_common import current_session, error_page
from idp.domain.entities import ACR_MFA, SsoSession, User
from idp.infra.db.repos_admin import AuditRepository
from idp.infra.db.repos_auth import SessionRepository, UserRepository
from idp.services.admin import AdminError, AdminService
from idp.services.panel import collect_stats, is_fresh
from idp.web.support import read_form, render, see_other

router = APIRouter(prefix="/panel")
Db = Annotated[AsyncSession, Depends(get_session)]
ADMIN_ROLE = "admin"
EXPIRED = "The form expired. Reload the page and try again."
PAGE = 50
MAX_SEQ_DIGITS = 18  # keeps the value inside a signed 64-bit database integer
ACTIONS = {"approve", "suspend", "resume", "restore"}
DESTRUCTIVE = {"suspend"}


async def require_admin(request: Request, db: AsyncSession) -> tuple[User, SsoSession] | Response:
    """Returns the admin and session, or the response that sends them to fix the problem."""
    session = await current_session(request, db)
    if session is None:
        return see_other("/account/login")
    user = await UserRepository(db).get_by_id(session.user_id)
    if user is None or not user.is_active:
        return see_other("/account/login")
    if ADMIN_ROLE not in await role_repository(db).names_for(user.id):
        return error_page(request, "You do not have access to the admin panel.", 403)
    if session.acr != ACR_MFA:
        return error_page(
            request, "The admin panel needs two-step verification. Set it up in your account.", 403
        )
    return user, session


def denied_response(result: tuple[User, SsoSession] | Response) -> Response | None:
    return result if isinstance(result, Response) else None


@router.get("")
async def dashboard(request: Request, db: Db) -> Response:
    admin = await require_admin(request, db)
    if (denied := denied_response(admin)) is not None:
        return denied
    stats = await collect_stats(db)
    return render(request, "panel_dashboard.html", {"stats": stats})


@router.get("/apps")
async def apps(request: Request, db: Db) -> Response:
    admin = await require_admin(request, db)
    if (denied := denied_response(admin)) is not None:
        return denied
    status = request.query_params.get("status") or None
    clients = await AdminService(db, "panel").list_clients(status, 100, 0)
    return render(request, "panel_apps.html", {"clients": clients, "status": status})


@router.get("/apps/{client_id}")
async def app_detail(client_id: str, request: Request, db: Db) -> Response:
    admin = await require_admin(request, db)
    if (denied := denied_response(admin)) is not None:
        return denied
    try:
        client = await AdminService(db, "panel").get_client(client_id)
    except AdminError:
        return error_page(request, "No such app.", 404)
    context = {"client": client, "notice": request.query_params.get("notice")}
    return render(request, "panel_app.html", context)


@router.post("/apps/{client_id}/{action}")
async def app_action(client_id: str, action: str, request: Request, db: Db) -> Response:
    admin = await require_admin(request, db)
    if (denied := denied_response(admin)) is not None:
        return denied
    user, session = admin  # type: ignore[misc]
    form = await read_form(request)
    if form is None:
        return error_page(request, EXPIRED, 403)
    if action not in ACTIONS:
        return error_page(request, "Unknown action.", 404)
    if action in DESTRUCTIVE and not is_fresh(session.auth_time):
        return error_page(
            request, "Sign in again to confirm this action (it needs a recent sign-in).", 403
        )
    try:
        await AdminService(db, str(user.id), audit_service(request, db)).transition(
            client_id, action
        )
    except AdminError as exc:
        return error_page(request, exc.message, exc.status)
    return see_other(f"/panel/apps/{client_id}?notice={action}")


@router.get("/sessions")
async def sessions(request: Request, db: Db) -> Response:
    admin = await require_admin(request, db)
    if (denied := denied_response(admin)) is not None:
        return denied
    live = await SessionRepository(db).list_all_live(100)
    rows = [{"info": s, "label": device_label(s.user_agent)} for s in live]
    return render(request, "panel_sessions.html", {"rows": rows})


@router.post("/sessions/revoke")
async def session_revoke(request: Request, db: Db) -> Response:
    admin = await require_admin(request, db)
    if (denied := denied_response(admin)) is not None:
        return denied
    user, session = admin  # type: ignore[misc]
    form = await read_form(request)
    if form is None:
        return error_page(request, EXPIRED, 403)
    if not is_fresh(session.auth_time, datetime.now(UTC)):
        return error_page(request, "Sign in again to confirm this action.", 403)
    await session_service(request, db).end(
        form.get("sid", ""), "admin_revoked", ("admin", str(user.id))
    )
    return see_other("/panel/sessions")


@router.get("/audit")
async def audit(request: Request, db: Db) -> Response:
    admin = await require_admin(request, db)
    if (denied := denied_response(admin)) is not None:
        return denied
    params = request.query_params
    raw_before = params.get("before", "")
    before = int(raw_before) if raw_before.isdigit() and len(raw_before) <= MAX_SEQ_DIGITS else None
    rows = await AuditRepository(db).search(
        params.get("action") or None, params.get("actor") or None, PAGE, before
    )
    context = {
        "rows": rows,
        "action": params.get("action", ""),
        "actor": params.get("actor", ""),
        "next_before": rows[-1].seq if len(rows) == PAGE else None,
        "chain": await audit_service(request, db).verify() if params.get("verify") else None,
    }
    return render(request, "panel_audit.html", context)

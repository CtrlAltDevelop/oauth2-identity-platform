"""Account pages for sessions and connected apps, and RP-initiated logout (spec §10.7, §12.3)."""

from typing import Annotated
from urllib.parse import quote

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from sqlalchemy.ext.asyncio import AsyncSession

from idp.api.account import form_user, signed_in_user
from idp.api.deps import get_session, logout_service, session_service
from idp.api.web_common import current_session, error_page
from idp.infra.db.repos_auth import ConsentRepository, SessionRepository
from idp.services.authorize import build_redirect
from idp.web.support import (
    SID_COOKIE,
    clear_cookie,
    leave_via_page,
    read_form,
    render,
    see_other,
)

router = APIRouter()
Db = Annotated[AsyncSession, Depends(get_session)]
EXPIRED = "The form expired. Reload the page and try again."
BROWSERS = ("Firefox", "Edg", "Chrome", "Safari")
SYSTEMS = ("iPhone", "iPad", "Android", "Mac OS X", "Windows", "Linux")


def device_label(user_agent: str | None) -> str:
    ua = user_agent or ""
    browser = next((b.replace("Edg", "Edge") for b in BROWSERS if b in ua), "Browser")
    system = next((s for s in SYSTEMS if s in ua), "unknown device")
    return f"{browser} on {system.replace('Mac OS X', 'macOS')}"


@router.get("/account/sessions")
async def sessions_page(request: Request, db: Db) -> Response:
    user = await signed_in_user(request, db)
    current = await current_session(request, db)
    if user is None or current is None:
        return see_other("/account/login")
    from datetime import UTC, datetime

    live = await SessionRepository(db).list_live(user.id, datetime.now(UTC))
    rows = [
        {"info": s, "label": device_label(s.user_agent), "this_device": s.id == current.id}
        for s in live
    ]
    return render(request, "account_sessions.html", {"rows": rows})


@router.post("/account/sessions/revoke")
async def session_revoke(request: Request, db: Db) -> Response:
    form, user, failure = await form_user(request, db)
    if failure is not None or form is None or user is None:
        return failure or see_other("/account/login")
    service = session_service(request, db)
    target = form.get("sid", "")
    info = await SessionRepository(db).get_info(target)
    if info is not None and info.user_id == user.id:  # never someone else's session (BOLA)
        await service.end(target, "user_revoked", ("user", str(user.id)))
    current = await current_session(request, db)
    response = see_other("/account/sessions")
    if current is None:
        clear_cookie(response, request.app.state.settings, SID_COOKIE)
    return response


@router.post("/account/sessions/revoke-all")
async def session_revoke_all(request: Request, db: Db) -> Response:
    form, user, failure = await form_user(request, db)
    if failure is not None or form is None or user is None:
        return failure or see_other("/account/login")
    await session_service(request, db).end_all(user.id, "user_revoked_all", ("user", str(user.id)))
    response = see_other("/account/login")
    clear_cookie(response, request.app.state.settings, SID_COOKIE)
    return response


@router.get("/account/apps")
async def apps_page(request: Request, db: Db) -> Response:
    user = await signed_in_user(request, db)
    if user is None:
        return see_other("/account/login")
    apps = await ConsentRepository(db).list_active(user.id)
    return render(request, "account_apps.html", {"apps": apps})


@router.post("/account/apps/remove")
async def app_remove(request: Request, db: Db) -> Response:
    form, user, failure = await form_user(request, db)
    if failure is not None or form is None or user is None:
        return failure or see_other("/account/login")
    consents = ConsentRepository(db)
    target = form.get("client_id", "")
    match = next((a for a in await consents.list_active(user.id) if a.client_id == target), None)
    if match is not None:
        await session_service(request, db).remove_app_access(
            user.id, match.client_pk, match.client_id, consents
        )
    return see_other("/account/apps")


@router.get("/logout")
async def logout_page(request: Request, db: Db) -> Response:
    params = request.query_params
    req = await logout_service(request, db).interpret(
        params.get("id_token_hint"), params.get("post_logout_redirect_uri"), params.get("state")
    )
    context = {
        "client": req.client,
        "hint": params.get("id_token_hint", ""),
        "redirect_uri": params.get("post_logout_redirect_uri", ""),
        "state": params.get("state", ""),
        "signed_in": await current_session(request, db) is not None,
    }
    return render(request, "logout.html", context)


@router.post("/logout")
async def logout_submit(request: Request, db: Db) -> Response:
    form = await read_form(request)
    if form is None:
        return error_page(request, EXPIRED, 403)
    req = await logout_service(request, db).interpret(
        form.get("id_token_hint") or None,
        form.get("post_logout_redirect_uri") or None,
        form.get("state") or None,
    )  # revalidated here: the hidden fields are not trusted
    if form.get("decision") != "signout":
        return render(
            request, "message.html", {"title": "Still signed in", "text": "Nothing changed."}
        )
    current = await current_session(request, db)
    if current is not None:
        await session_service(request, db).end(current.id, "logout", ("user", str(current.user_id)))
    if req.client is not None and req.redirect_uri:
        params = {"state": req.state} if req.state else {}
        response: Response = leave_via_page(request, build_redirect(req.redirect_uri, params))
    else:
        response = see_other("/logged-out" + (f"?c={quote(req.client.name)}" if req.client else ""))
    clear_cookie(response, request.app.state.settings, SID_COOKIE)
    return response


@router.get("/logged-out")
async def logged_out(request: Request) -> Response:
    return render(
        request, "message.html", {"title": "Signed out", "text": "You have been signed out."}
    )

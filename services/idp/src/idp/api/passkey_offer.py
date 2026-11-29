"""Optional passkey set-up offered once after a password sign-in (never required; skippable)."""

from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from sqlalchemy.ext.asyncio import AsyncSession

from idp.api.deps import get_session
from idp.api.web_common import (
    ACCOUNT_HOME,
    ALLOWED_NEXT,
    NEXT_COOKIE,
    OFFER_COOKIE,
    SKIP_COOKIE,
    SKIP_TTL,
    current_session,
    error_page,
)
from idp.infra.db.repos_auth import UserRepository
from idp.infra.db.repos_mfa import PasskeyRepository
from idp.web.support import clear_cookie, get_cookie, read_form, render, see_other, set_cookie

router = APIRouter()
Db = Annotated[AsyncSession, Depends(get_session)]


def _continue(request: Request) -> Response:
    """Back to where the sign-in was headed: the client's flow, or the account (spec §32)."""
    settings = request.app.state.settings
    if get_cookie(request, OFFER_COOKIE) == "flow":
        response = see_other("/login/continue")
    else:
        wanted = get_cookie(request, NEXT_COOKIE)
        response = see_other(wanted if wanted in ALLOWED_NEXT else ACCOUNT_HOME)
    clear_cookie(response, settings, OFFER_COOKIE)
    clear_cookie(response, settings, NEXT_COOKIE)
    return response


@router.get("/passkey-offer")
async def offer_page(request: Request, db: Db) -> Response:
    session = await current_session(request, db)
    if session is None:
        return see_other("/")
    if get_cookie(request, SKIP_COOKIE) or await PasskeyRepository(db).list_for_user(
        session.user_id
    ):
        return _continue(request)
    user = await UserRepository(db).get_by_id(session.user_id)
    return render(request, "passkey_offer.html", {"email": user.email if user else ""})


@router.post("/passkey-offer/skip")
async def skip(request: Request, db: Db) -> Response:
    form = await read_form(request)
    if form is None:
        return error_page(request, "The form expired. Reload the page and try again.", 403)
    if await current_session(request, db) is None:
        return see_other("/")
    response = _continue(request)
    set_cookie(response, request.app.state.settings, SKIP_COOKIE, "1", max_age=SKIP_TTL)
    return response


@router.get("/passkey-offer/continue")
async def after_adding(request: Request, db: Db) -> Response:
    """Where the page sends the browser once a passkey was added."""
    if await current_session(request, db) is None:
        return see_other("/")
    return _continue(request)

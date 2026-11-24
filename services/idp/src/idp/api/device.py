"""Device authorization endpoint and the verification pages (RFC 8628)."""

from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy.ext.asyncio import AsyncSession

from idp.api.account import form_user, signed_in_user
from idp.api.deps import audit_service, device_codes, device_service, get_session
from idp.api.token import NO_STORE, _authenticated_client, _read_form
from idp.api.web_common import NEXT_COOKIE, client_ip, current_session
from idp.infra.db.repositories import ClientRepository
from idp.services.device import normalise_user_code
from idp.web.support import get_cookie, render, see_other, set_cookie

router = APIRouter()
Db = Annotated[AsyncSession, Depends(get_session)]
LOOKUPS_PER_MINUTE = 10
WINDOW = 60
NEXT_TTL = 600
MAX_MISSES = 5
MISS_WINDOW = 600
LOCKED = "Too many wrong codes. Try again in a few minutes."
BAD_CODE = "That code was not recognised. Check it and try again."


@router.post("/device_authorization")
async def device_authorization(request: Request, db: Db) -> JSONResponse:
    form = await _read_form(request)
    client = await _authenticated_client(request, db, form)
    body = await device_service(request, db).start(client, form.get("scope"), form.get("resource"))
    return JSONResponse(body, headers=NO_STORE)


async def _login_redirect(request: Request) -> Response:
    response = see_other("/account/login")
    set_cookie(response, request.app.state.settings, NEXT_COOKIE, "/device", max_age=NEXT_TTL)
    return response


@router.get("/device")
async def device_page(request: Request, db: Db) -> Response:
    if await signed_in_user(request, db) is None:
        return await _login_redirect(request)
    return render(request, "device.html", {"user_code": request.query_params.get("user_code", "")})


@router.post("/device")
async def device_lookup(request: Request, db: Db) -> Response:
    form, user, failure = await form_user(request, db)
    if failure is not None or form is None or user is None:
        return failure or await _login_redirect(request)
    limiter = request.app.state.rate_limiter
    if not await limiter.allow(
        f"device:{client_ip(request)}:{user.id}", LOOKUPS_PER_MINUTE, WINDOW
    ):
        return render(request, "device.html", {"error": "Too many attempts. Wait a minute."}, 429)
    code = form.get("user_code", "")
    pending = await device_service(request, db).pending(code)
    client = await ClientRepository(db).get_by_client_id(pending.client_id) if pending else None
    if pending is None or client is None or not client.is_active:
        # a wrong code counts against the person guessing: 5 misses in 10 minutes locks them out
        if not await limiter.allow(f"device-miss:{user.id}", MAX_MISSES, MISS_WINDOW):
            return render(request, "device.html", {"error": LOCKED}, 429)
        return render(request, "device.html", {"error": BAD_CODE, "user_code": code}, 400)
    context = {"client": client, "scopes": list(pending.scopes), "user_code": pending.user_code}
    return render(request, "device_confirm.html", context)


@router.post("/device/decision")
async def device_decision(request: Request, db: Db) -> Response:
    form, user, failure = await form_user(request, db)
    session = await current_session(request, db)
    if failure is not None or form is None or user is None or session is None:
        return failure or await _login_redirect(request)
    limiter = request.app.state.rate_limiter
    if not await limiter.allow(f"device-decision:{user.id}", LOOKUPS_PER_MINUTE, WINDOW):
        return render(request, "device.html", {"error": "Too many attempts. Wait a minute."}, 429)
    code = normalise_user_code(form.get("user_code", ""))
    approve = form.get("decision") == "approve"
    pending = await device_service(request, db).pending(code)
    if pending is None:
        if not await limiter.allow(f"device-miss:{user.id}", MAX_MISSES, MISS_WINDOW):
            return render(request, "device.html", {"error": LOCKED}, 429)
        return render(request, "device.html", {"error": BAD_CODE}, 400)
    await device_codes(db).decide(
        code,
        "approved" if approve else "denied",
        user.id,
        (session.id, session.auth_time, session.acr, session.amr),
    )
    await audit_service(request, db).record(
        "device.approved" if approve else "device.denied",
        ("user", str(user.id)),
        target=("client", pending.client_id),
        client_id=pending.client_id,
        session_id=session.id,
    )
    text = "You can return to your device." if approve else "The request was denied."
    return render(request, "message.html", {"title": "Done", "text": text})


__all__ = ["get_cookie", "router"]

"""Second step of sign-in: TOTP / recovery code, and passkeys (spec §10.8)."""

from datetime import UTC, datetime
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy.ext.asyncio import AsyncSession
from webauthn import base64url_to_bytes

from idp.api.deps import audit_service, get_session, mfa_service, passkey_service
from idp.api.web_common import (
    MFA_MAX_ATTEMPTS,
    MfaPending,
    clear_mfa,
    client_ip,
    error_page,
    finish_login,
    load_mfa,
    note_mfa_failure,
    pending,
    users_service,
)
from idp.domain.entities import ACR_MFA, User
from idp.infra.db.repos_auth import UserRepository
from idp.infra.db.repos_mfa import PasskeyRepository
from idp.services.passkeys import parse_credential
from idp.services.users import normalise_email
from idp.web.support import (
    csrf_header_ok,
    get_cookie,
    read_form,
    render,
    see_other,
)

router = APIRouter()
Db = Annotated[AsyncSession, Depends(get_session)]
WINDOW = 60
MAX_JSON_BYTES = 16 * 1024
EXPIRED = "The form expired. Reload the page and try again."


async def _client_view(request: Request, db: AsyncSession):  # type: ignore[no-untyped-def]
    _, _, view = await pending(request, db)
    return view.client if view else None


async def _mfa_user(db: AsyncSession, state: MfaPending) -> User | None:
    user = await UserRepository(db).get_by_id(state.user_id)
    return user if user is not None and user.is_active else None


@router.get("/login/mfa")
async def mfa_page(request: Request, db: Db) -> Response:
    state = await load_mfa(request)
    if state is None:
        return see_other("/login")
    passkey = bool(await PasskeyRepository(db).list_for_user(state.user_id))
    context = {"client": await _client_view(request, db), "passkey": passkey}
    return render(request, "login_mfa.html", context)


async def _mfa_rejected(
    request: Request, db: AsyncSession, state: MfaPending, user: User
) -> Response:
    await users_service(request, db).record_failure(user)  # shares the password lockout counter
    await audit_service(request, db).record("login.mfa_failed", ("user", str(user.id)), "failure")
    context = {"client": await _client_view(request, db), "error": "That code did not work."}
    if not await note_mfa_failure(request, state):
        response = see_other("/login")
        await clear_mfa(request, response)
        return response
    return render(request, "login_mfa.html", context, 401)


@router.post("/login/mfa")
async def mfa_submit(request: Request, db: Db) -> Response:
    form = await read_form(request)
    if form is None:
        return error_page(request, EXPIRED, 403)
    state = await load_mfa(request)
    user = await _mfa_user(db, state) if state else None
    if state is None or user is None:
        return see_other("/login")
    limiter = request.app.state.rate_limiter
    if not await limiter.allow(f"mfa:{user.id}:{client_ip(request)}", MFA_MAX_ATTEMPTS, WINDOW):
        context = {"client": await _client_view(request, db), "error": "Too many attempts."}
        return render(request, "login_mfa.html", context, 429)
    mfa = mfa_service(request, db)
    code = form.get("code", "")
    ok = (
        await mfa.verify_recovery(user.id, code)
        if form.get("kind") == "recovery"
        else await mfa.verify_totp(user.id, code)
    )
    if not ok:
        return await _mfa_rejected(request, db, state, user)
    await users_service(request, db).record_success(user)
    return await finish_login(
        request, db, user.id, (("pwd", "otp"), ACR_MFA), account=state.account
    )


async def _passkey_user(request: Request, db: AsyncSession) -> tuple[UUID | None, str, bool]:
    """Who is signing in with a passkey: the MFA user, or whoever the login email names."""
    state = await load_mfa(request)
    if state is not None:
        return state.user_id, f"mfa:{get_cookie(request, 'mfa')}", True
    handle, _, view = await pending(request, db)
    email = normalise_email(view.login_email, True) if view and view.login_email else None
    user = await UserRepository(db).get_by_email(email) if email else None
    return (user.id if user and user.is_active else None), f"login:{handle}", False


async def read_json_body(request: Request) -> dict[str, Any] | None:
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_JSON_BYTES:
            return None
    return parse_credential(body)


@router.post("/login/passkey/options")
async def passkey_login_options(request: Request, db: Db) -> Response:
    if not csrf_header_ok(request):
        return JSONResponse({"error": "csrf"}, status_code=403)
    user_id, context, second_factor = await _passkey_user(request, db)
    options = await passkey_service(request, db).authentication_options(
        user_id if second_factor else None, context
    )
    return Response(options, media_type="application/json", headers={"Cache-Control": "no-store"})


@router.post("/login/passkey/verify")
async def passkey_login_verify(request: Request, db: Db) -> Response:
    if not csrf_header_ok(request):
        return JSONResponse({"error": "csrf"}, status_code=403)
    credential = await read_json_body(request)
    user_id, context, second_factor = await _passkey_user(request, db)
    if not second_factor and credential is not None:
        user_id = _user_from_handle(
            credential
        )  # discoverable credential: userHandle names the user
    refused = JSONResponse({"error": "passkey_failed"}, status_code=401)
    if credential is None or user_id is None:
        return refused
    limiter = request.app.state.rate_limiter
    if not await limiter.allow(f"passkey:{user_id}:{client_ip(request)}", MFA_MAX_ATTEMPTS, WINDOW):
        return JSONResponse({"error": "rate_limited"}, status_code=429)
    user = await UserRepository(db).get_by_id(user_id)
    if user is None or (not second_factor and _is_locked(user)):
        return refused
    if not await passkey_service(request, db).authenticate(user_id, context, credential):
        return refused
    amr = ("pwd", "hwk") if second_factor else ("hwk",)
    state = await load_mfa(request)
    return await finish_login(
        request,
        db,
        user_id,
        (amr, ACR_MFA),
        account=bool(state and state.account),
        as_json=True,
    )


def _user_from_handle(credential: dict[str, Any]) -> UUID | None:
    handle = (credential.get("response") or {}).get("userHandle")
    if not isinstance(handle, str):
        return None
    try:
        return UUID(bytes=base64url_to_bytes(handle))
    except ValueError:
        return None


def _is_locked(user: User) -> bool:
    return user.locked_until is not None and user.locked_until > datetime.now(UTC)


@router.get("/login/mfa/cancel")
async def mfa_cancel(request: Request) -> Response:
    response = see_other("/login")
    await clear_mfa(request, response)
    return response

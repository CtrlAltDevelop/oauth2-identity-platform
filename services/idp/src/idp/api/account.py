"""Self-service account pages: sign-in and security settings (spec §9.2, §10.8)."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response
from sqlalchemy.ext.asyncio import AsyncSession

from idp.api.deps import (
    account_mail_service,
    audit_service,
    get_session,
    mfa_service,
    passkey_service,
    privacy_service,
)
from idp.api.login_mfa import read_json_body
from idp.api.web_common import (
    begin_mfa,
    client_ip,
    current_session,
    error_page,
    finish_login,
    users_service,
)
from idp.domain.entities import ACR_PWD, User
from idp.infra.crypto.hashing import verify_secret_async
from idp.infra.db.repos_auth import UserRepository
from idp.infra.db.repos_mfa import PasskeyRepository
from idp.services.panel import is_fresh
from idp.web.support import (
    SID_COOKIE,
    clear_cookie,
    csrf_header_ok,
    read_form,
    render,
    see_other,
)

router = APIRouter()
Db = Annotated[AsyncSession, Depends(get_session)]
WINDOW = 60
EXPIRED = "The form expired. Reload the page and try again."


async def signed_in_user(request: Request, db: AsyncSession) -> User | None:
    session = await current_session(request, db)
    if session is None:
        return None
    user = await UserRepository(db).get_by_id(session.user_id)
    return user if user is not None and user.is_active else None


async def _recent_sign_in(request: Request, db: AsyncSession) -> bool:
    """Adding or swapping a factor needs a sign-in from the last 5 minutes (stolen cookie)."""
    session = await current_session(request, db)
    return session is not None and is_fresh(session.auth_time)


async def _reauthenticated(user: User, password: str) -> bool:
    """Sensitive changes ask for the password again, even inside a live session."""
    return user.password_hash is None or await verify_secret_async(user.password_hash, password)


@router.get("/account/login")
async def account_login_page(request: Request) -> Response:
    return render(request, "account_login.html")


@router.post("/account/login")
async def account_login(request: Request, db: Db) -> Response:
    form = await read_form(request)
    if form is None:
        return error_page(request, EXPIRED, 403)
    state, ip = request.app.state, client_ip(request)
    email = form.get("email", "").strip().lower()
    if not (
        await state.rate_limiter.allow(
            f"login:{email}:{ip}", state.settings.login_rate_limit_per_minute, WINDOW
        )
        and await state.rate_limiter.allow(f"login-ip:{ip}", 30, WINDOW)
    ):
        return render(request, "account_login.html", {"error": "Too many attempts."}, 429)
    user = await users_service(request, db).authenticate(email, form.get("password", ""))
    if user is None:
        context = {"error": "Incorrect email or password.", "email": email}
        return render(request, "account_login.html", context, 401)
    if await mfa_service(request, db).has_second_factor(user.id):
        return await begin_mfa(request, user.id, account=True)
    return await finish_login(request, db, user.id, (("pwd",), ACR_PWD), account=True)


@router.get("/account/security")
async def security_page(request: Request, db: Db) -> Response:
    user = await signed_in_user(request, db)
    if user is None:
        return see_other("/account/login")
    mfa = mfa_service(request, db)
    context = {
        "user": user,
        "totp": await mfa.has_totp(user.id),
        "passkeys": await PasskeyRepository(db).list_for_user(user.id),
        "recovery_left": await mfa.recovery_remaining(user.id),
        "notice": request.query_params.get("notice"),
    }
    return render(request, "account_security.html", context)


async def form_user(request: Request, db: AsyncSession):  # type: ignore[no-untyped-def]
    """CSRF-checked form plus the signed-in user, or an error response."""
    form = await read_form(request)
    if form is None:
        return None, None, error_page(request, EXPIRED, 403)
    user = await signed_in_user(request, db)
    if user is None:
        return None, None, see_other("/account/login")
    return form, user, None


@router.post("/account/verify/resend")
async def resend_verification(request: Request, db: Db) -> Response:
    form, user, failure = await form_user(request, db)
    if failure is not None or form is None or user is None:
        return failure or see_other("/account/login")
    limiter = request.app.state.rate_limiter
    if await limiter.allow(f"verify-resend:{user.id}", 3, 3600):
        await account_mail_service(request, db).send_verification(user)
    return see_other("/account/security?notice=verification-sent")


@router.post("/account/totp/start")
async def totp_start(request: Request, db: Db) -> Response:
    form, user, failure = await form_user(request, db)
    if failure is not None or form is None or user is None:
        return failure or see_other("/account/login")
    if not await _recent_sign_in(request, db):
        return see_other("/account/login")
    enrollment = await mfa_service(request, db).begin_enrollment(user)
    if enrollment is None:
        return see_other("/account/security?notice=totp-exists")
    return render(request, "account_totp.html", {"enrollment": enrollment})


@router.post("/account/totp/confirm")
async def totp_confirm(request: Request, db: Db) -> Response:
    form, user, failure = await form_user(request, db)
    if failure is not None or form is None or user is None:
        return failure or see_other("/account/login")
    mfa = mfa_service(request, db)
    codes = await mfa.confirm_enrollment(user, form.get("code", ""))
    if codes is None:
        context = {"enrollment": await mfa.current_enrollment(user), "error": "Code did not match."}
        return render(request, "account_totp.html", context, 400)
    return render(request, "account_recovery.html", {"codes": codes})


@router.post("/account/totp/disable")
async def totp_disable(request: Request, db: Db) -> Response:
    form, user, failure = await form_user(request, db)
    if failure is not None or form is None or user is None:
        return failure or see_other("/account/login")
    if not await _reauthenticated(user, form.get("password", "")):
        return see_other("/account/security?notice=wrong-password")
    await mfa_service(request, db).disable_totp(user.id)
    return see_other("/account/security?notice=totp-disabled")


@router.post("/account/recovery/regenerate")
async def recovery_regenerate(request: Request, db: Db) -> Response:
    form, user, failure = await form_user(request, db)
    if failure is not None or form is None or user is None:
        return failure or see_other("/account/login")
    mfa = mfa_service(request, db)
    if not await mfa.has_second_factor(user.id) or not await _reauthenticated(
        user, form.get("password", "")
    ):
        return see_other("/account/security?notice=wrong-password")
    return render(
        request, "account_recovery.html", {"codes": await mfa.new_recovery_codes(user.id)}
    )


@router.post("/account/passkeys/{passkey_id}/delete")
async def passkey_delete(passkey_id: UUID, request: Request, db: Db) -> Response:
    form, user, failure = await form_user(request, db)
    if failure is not None or form is None or user is None:
        return failure or see_other("/account/login")
    if not await _reauthenticated(user, form.get("password", "")):
        return see_other("/account/security?notice=wrong-password")
    await PasskeyRepository(db).delete(user.id, passkey_id)
    return see_other("/account/security?notice=passkey-removed")


@router.post("/account/passkeys/options")
async def passkey_register_options(request: Request, db: Db) -> Response:
    user = await signed_in_user(request, db)
    if user is None or not csrf_header_ok(request) or not await _recent_sign_in(request, db):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    session = await current_session(request, db)
    try:
        options = await passkey_service(request, db).registration_options(
            user, session.id if session else ""
        )
    except ValueError:
        return JSONResponse({"error": "limit"}, status_code=409)
    return Response(options, media_type="application/json", headers={"Cache-Control": "no-store"})


@router.post("/account/passkeys/register")
async def passkey_register(request: Request, db: Db) -> Response:
    user = await signed_in_user(request, db)
    if user is None or not csrf_header_ok(request) or not await _recent_sign_in(request, db):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    body = await read_json_body(request)
    session = await current_session(request, db)
    credential = body.get("credential") if body else None
    if not isinstance(credential, dict) or session is None:
        return JSONResponse({"error": "invalid"}, status_code=400)
    name = str(body.get("name", "Passkey")) if body else "Passkey"
    if not await passkey_service(request, db).register(user, session.id, credential, name):
        return JSONResponse({"error": "invalid"}, status_code=400)
    return JSONResponse({"ok": True})


@router.get("/account/privacy")
async def privacy_page(request: Request, db: Db) -> Response:
    user = await signed_in_user(request, db)
    if user is None:
        return see_other("/account/login")
    return render(request, "account_privacy.html", {"notice": request.query_params.get("notice")})


@router.get("/account/privacy/export")
async def privacy_export(request: Request, db: Db) -> Response:
    user = await signed_in_user(request, db)
    if user is None or not await _recent_sign_in(request, db):
        return see_other("/account/login")
    data = await privacy_service(request, db).export(user.id)
    await audit_service(request, db).record("user.exported", ("user", str(user.id)))
    return JSONResponse(
        data,
        headers={
            "Content-Disposition": 'attachment; filename="my-data.json"',
            "Cache-Control": "no-store",
        },
    )


@router.post("/account/privacy/delete")
async def privacy_delete(request: Request, db: Db) -> Response:
    form, user, failure = await form_user(request, db)
    if failure is not None or form is None or user is None:
        return failure or see_other("/account/login")
    if form.get("confirm") != "DELETE" or not await _reauthenticated(
        user, form.get("password", "")
    ):
        return see_other("/account/privacy?notice=not-confirmed")
    if not await _recent_sign_in(request, db):
        return see_other("/account/login")
    await privacy_service(request, db).erase(user.id)
    response = see_other("/account/login")
    clear_cookie(response, request.app.state.settings, SID_COOKIE)
    return response

"""E-mail verification and password recovery pages (spec §10.8)."""

from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from sqlalchemy.ext.asyncio import AsyncSession

from idp.api.deps import account_mail_service, audit_service, get_session, session_service
from idp.api.web_common import client_ip, error_page, users_service
from idp.services.users import RegistrationError, normalise_email
from idp.web.support import read_form, render

router = APIRouter()
Db = Annotated[AsyncSession, Depends(get_session)]
EXPIRED = "The form expired. Reload the page and try again."
SENT = "If that address has an account, a message is on its way."
BAD_LINK = "This link is invalid or has expired."


def _message(request: Request, title: str, text: str, status: int = 200) -> Response:
    return render(request, "message.html", {"title": title, "text": text}, status)


@router.get("/verify-email")
async def verify_page(request: Request) -> Response:
    token = request.query_params.get("token", "")
    return render(request, "verify_email.html", {"token": token})


@router.post("/verify-email")
async def verify_submit(request: Request, db: Db) -> Response:
    form = await read_form(request)  # a POST: mail scanners that only GET links cannot burn it
    if form is None:
        return error_page(request, EXPIRED, 403)
    if not await account_mail_service(request, db).verify(form.get("token", "")):
        return _message(request, "Link expired", BAD_LINK, 400)
    return _message(request, "Email confirmed", "Your email address is verified.")


@router.get("/forgot")
async def forgot_page(request: Request) -> Response:
    return render(request, "forgot.html")


@router.post("/forgot")
async def forgot_submit(request: Request, db: Db) -> Response:
    form = await read_form(request)
    if form is None:
        return error_page(request, EXPIRED, 403)
    limiter, ip = request.app.state.rate_limiter, client_ip(request)
    email = normalise_email(form.get("email", ""), not request.app.state.settings.is_https) or ""
    if await limiter.allow(f"forgot-ip:{ip}", 10, 3600) and await limiter.allow(
        f"forgot:{email}", 3, 3600
    ):
        await account_mail_service(request, db).request_reset(email)
    return _message(request, "Check your email", SENT)  # identical whether or not it exists


@router.get("/reset")
async def reset_page(request: Request) -> Response:
    return render(request, "reset.html", {"token": request.query_params.get("token", "")})


@router.post("/reset")
async def reset_submit(request: Request, db: Db) -> Response:
    form = await read_form(request)
    if form is None:
        return error_page(request, EXPIRED, 403)
    token = form.get("token", "")
    try:
        user_id = await account_mail_service(request, db).reset_password(
            token, form.get("password", ""), users_service(request, db)
        )
    except RegistrationError as exc:
        return render(request, "reset.html", {"token": token, "error": str(exc)}, 400)
    if user_id is None:
        return _message(request, "Link expired", BAD_LINK, 400)
    await session_service(request, db).end_all(user_id, "password_reset", ("user", str(user_id)))
    await audit_service(request, db).record(
        "password.reset", ("user", str(user_id)), details={"sessions": "all revoked"}
    )
    return _message(request, "Password changed", "Sign in again with your new password.")

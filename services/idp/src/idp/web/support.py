"""Cookies, CSRF, rendering and security headers for the HTML pages (spec §13.4, §29.1, §32)."""

import hmac
import secrets
from pathlib import Path
from typing import Any

from fastapi import Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint

from idp.config import Settings

BASE_DIR = Path(__file__).parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))
AUTH_REQ_COOKIE = "auth_req"
SID_COOKIE = "sid"
CSRF_COOKIE = "csrf"
CSRF_FIELD = "csrf_token"
CSRF_BYTES = 32
MAX_FORM_BYTES = 8 * 1024

SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "X-Frame-Options": "DENY",
}
HSTS = "max-age=63072000; includeSubDomains"


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    def __init__(self, app: Any, hsts: bool) -> None:
        super().__init__(app)
        self._hsts = hsts

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        if self._hsts:
            response.headers.setdefault("Strict-Transport-Security", HSTS)
        return response


def cookie_name(settings: Settings, base: str) -> str:
    return f"__Host-{base}" if settings.is_https else base


def get_cookie(request: Request, base: str) -> str | None:
    return request.cookies.get(cookie_name(request.app.state.settings, base))


def set_cookie(
    response: Response, settings: Settings, base: str, value: str, max_age: int | None = None
) -> None:
    response.set_cookie(
        cookie_name(settings, base),
        value,
        max_age=max_age,
        httponly=True,
        secure=settings.is_https,
        samesite="lax",
        path="/",
    )


def clear_cookie(response: Response, settings: Settings, base: str) -> None:
    response.delete_cookie(cookie_name(settings, base), path="/")


def render(
    request: Request, template: str, context: dict[str, Any] | None = None, status: int = 200
) -> HTMLResponse:
    """Render a page with a CSRF token (double-submit cookie) and no-store caching."""
    settings: Settings = request.app.state.settings
    token = get_cookie(request, CSRF_COOKIE) or secrets.token_urlsafe(CSRF_BYTES)
    response = templates.TemplateResponse(
        request,
        template,
        {
            **(context or {}),
            "csrf_token": token,
            "upstream_name": settings.upstream_name if settings.upstream_issuer else "",
        },
        status_code=status,
    )
    response.headers["Cache-Control"] = "no-store"
    set_cookie(response, settings, CSRF_COOKIE, token)
    return response


async def read_form(request: Request) -> dict[str, str] | None:
    """Parse a small urlencoded form and verify its CSRF token. None means reject."""
    from urllib.parse import parse_qsl

    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_FORM_BYTES:
            return None
    try:
        fields = dict(parse_qsl(body.decode(), keep_blank_values=True))
    except (UnicodeDecodeError, ValueError):
        return None
    cookie = get_cookie(request, CSRF_COOKIE) or ""
    if not cookie or not hmac.compare_digest(cookie, fields.get(CSRF_FIELD, "")):
        return None
    return fields


def leave_via_page(request: Request, url: str) -> HTMLResponse:
    """Hand the browser to the client through a page, not a redirect chain from a form POST.

    Chrome applies the CSP `form-action 'self'` to every redirect after a form submission,
    which would block the final redirect to the client's redirect_uri.
    """
    response = templates.TemplateResponse(request, "redirecting.html", {"url": url})
    response.headers["Cache-Control"] = "no-store"
    return response


def see_other(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303, headers={"Cache-Control": "no-store"})


def csrf_header_ok(request: Request) -> bool:
    """Double-submit check for the JSON (fetch) endpoints: header must equal the cookie."""
    cookie = get_cookie(request, CSRF_COOKIE) or ""
    header = request.headers.get("x-csrf-token", "")
    return bool(cookie) and hmac.compare_digest(cookie, header)

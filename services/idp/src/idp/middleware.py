"""Cross-cutting ASGI middleware: request ids, metrics, admin plane limits, Origin checks."""

import time
import uuid
from collections.abc import Awaitable, Callable, MutableMapping
from ipaddress import ip_address, ip_network
from typing import Any
from urllib.parse import urlsplit

import structlog
from starlette.requests import Request
from starlette.responses import PlainTextResponse, Response
from starlette.types import ASGIApp, Receive, Scope, Send

from idp.infra.metrics import HTTP_LATENCY, HTTP_REQUESTS

ADMIN_PREFIXES = ("/panel", "/admin")
UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
# Machine endpoints are called by servers (no browser Origin to compare) and are bearer/client
# authenticated, not cookie authenticated, so a CSRF check does not apply to them.
MACHINE_PATHS = ("/token", "/par", "/revoke", "/introspect", "/device_authorization", "/userinfo")
Handler = Callable[[Request], Awaitable[Response]]


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}".lower()


class ObservabilityMiddleware:
    """Request id into every log line, plus latency and status metrics per route template."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request_id = uuid.uuid4().hex[:16]
        structlog.contextvars.bind_contextvars(request_id=request_id)
        started = time.perf_counter()
        status = {"code": 500}

        async def tracking_send(message: MutableMapping[str, Any]) -> None:
            if message["type"] == "http.response.start":
                status["code"] = int(message["status"])
                headers = list(message.get("headers", []))
                headers.append((b"x-request-id", request_id.encode()))
                message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, receive, tracking_send)
        finally:
            route = getattr(scope.get("route"), "path", "unmatched")
            HTTP_REQUESTS.labels(scope["method"], route, str(status["code"])).inc()
            HTTP_LATENCY.labels(route).observe(time.perf_counter() - started)
            structlog.contextvars.clear_contextvars()


class AdminPlaneMiddleware:
    """Admin pages and API answer only on the admin host and from allowed addresses (§29.1).

    Unset, it does nothing (single-listener development). A wrong host gets a plain 404, so
    the public listener does not even reveal that an admin plane exists.
    """

    def __init__(self, app: ASGIApp, admin_host: str, allowed_ips: str) -> None:
        self.app = app
        self._host = admin_host.lower()
        self._networks = [
            ip_network(n.strip(), strict=False) for n in allowed_ips.split(",") if n.strip()
        ]

    def _allowed(self, host_header: str, client_ip: str) -> bool:
        if self._host and host_header.split(":")[0].lower() != self._host:
            return False
        if not self._networks:
            return True
        try:
            return any(ip_address(client_ip) in net for net in self._networks)
        except ValueError:
            return False

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope["path"].startswith(ADMIN_PREFIXES):
            request = Request(scope)
            client = request.client.host if request.client else ""
            if not self._allowed(request.headers.get("host", ""), client):
                await PlainTextResponse("Not Found", status_code=404)(scope, receive, send)
                return
        await self.app(scope, receive, send)


class OriginCheckMiddleware:
    """Defence in depth next to the CSRF token: a browser POST must come from our own origin.

    Browsers send `Sec-Fetch-Site` on every request, and it is the reliable signal: our pages use
    `Referrer-Policy: no-referrer`, which makes Chrome send `Origin: null` even on same-origin
    form posts, so `Origin` alone would reject every genuine sign-in. Order of trust:
    cross-site is refused; same-origin (or user-initiated) is allowed; otherwise fall back to
    `Origin`/`Referer`, where an explicit `null` is refused and a missing header (a non-browser
    client) is allowed, the CSRF token still applies.
    """

    def __init__(self, app: ASGIApp, allowed_origins: set[str]) -> None:
        self.app = app
        self._allowed = {o.lower() for o in allowed_origins}

    def _acceptable(self, request: Request) -> bool:
        site = request.headers.get("sec-fetch-site")
        if site == "cross-site":
            return False
        if site in ("same-origin", "none"):
            return True
        origin = request.headers.get("origin") or request.headers.get("referer")
        if origin is None:
            return True
        if origin == "null":
            return False  # a sandboxed or opaque context, and no Fetch Metadata to vouch for it
        return _origin(origin) in self._allowed | {_host_origin(request)}

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and scope["method"] in UNSAFE_METHODS:
            path = scope["path"]
            machine = path.startswith(MACHINE_PATHS) or path.startswith("/admin/")
            if not machine and not self._acceptable(Request(scope)):
                await PlainTextResponse("Forbidden", status_code=403)(scope, receive, send)
                return
        await self.app(scope, receive, send)


def _host_origin(request: Request) -> str:
    return f"{request.url.scheme}://{request.headers.get('host', '')}".lower()

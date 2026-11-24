"""Demo web client: authorization code + PKCE (S256), `state`, and `iss` (RFC 9207) checks.

A public client: it holds no secret, PKCE is its proof. Tokens stay server-side; the browser
only gets a signed session cookie that points at them.
"""

import base64
import hashlib
import json
import secrets
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from joserfc import jwt
from joserfc.errors import JoseError
from joserfc.jwk import KeySet
from pydantic_settings import BaseSettings, SettingsConfigDict
from starlette.middleware.sessions import SessionMiddleware

TEMPLATES = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
VERIFIER_BYTES = 48  # 64 base64url chars, within RFC 7636's 43..128
HTTP_TIMEOUT = 10.0


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="DEMO_", extra="ignore")

    issuer: str = "http://localhost:8000"
    # The browser talks to the IdP at `issuer`; inside Docker the server may use another host.
    token_url: str = "http://localhost:8000/token"  # noqa: S105 - an endpoint URL
    client_id: str = "demo-web"
    redirect_uri: str = "http://localhost:3000/callback"
    resource: str = "orders-api"
    scope: str = "openid profile orders:read orders:write"
    post_logout_redirect_uri: str = "http://localhost:3000/"
    jwks_url: str = "http://localhost:8000/jwks.json"
    orders_url: str = "http://localhost:8001"
    session_secret: str = "dev-only-change-me"  # noqa: S105 - signs the demo cookie only


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _claims(token: str) -> dict[str, Any]:
    """Decode WITHOUT verifying: for display on /debug only. Resource servers verify."""
    try:
        payload = token.split(".")[1]
        return dict(json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))))
    except (IndexError, ValueError):
        return {}


BACKCHANNEL_EVENT = "http://schemas.openid.net/event/backchannel-logout"
LOGOUT_TOKEN_TYP = "logout+jwt"  # noqa: S105  # nosec B105 - JWT media type


async def _verify_logout_token(cfg: "Settings", token: str) -> dict[str, Any] | None:
    """OIDC Back-Channel Logout 1.0 §2.6: signature, iss, aud, typ, events, no nonce."""
    try:
        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
            keys = KeySet.import_key_set((await client.get(cfg.jwks_url)).json())
        decoded = jwt.decode(token, keys, algorithms=["ES256", "RS256"])
        jwt.JWTClaimsRegistry(
            iss={"essential": True, "value": cfg.issuer},
            aud={"essential": True, "value": cfg.client_id},
            exp={"essential": True},
            iat={"essential": True},
            jti={"essential": True},
        ).validate(decoded.claims)
    except (JoseError, ValueError, KeyError, httpx.HTTPError):
        return None
    claims = dict(decoded.claims)
    typ = str(decoded.header.get("typ", "")).lower()
    valid = (
        typ == LOGOUT_TOKEN_TYP
        and BACKCHANNEL_EVENT in claims.get("events", {})
        and "nonce" not in claims
        and bool(claims.get("sid"))
    )
    return claims if valid else None


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or Settings()
    revoked_sids: set[str] = (
        set()
    )  # ponytail: in memory; a real app keeps this in its session store

    def signed_in(request: Request) -> bool:
        """A session the IdP ended (back-channel) is dropped on its next request."""
        if request.session.get("sid") in revoked_sids:
            request.session.clear()
        return "token" in request.session

    app = FastAPI(title="demo-web", docs_url=None, redoc_url=None)
    app.add_middleware(
        SessionMiddleware,
        secret_key=cfg.session_secret,
        # cookies are shared across ports on one host: two apps need two cookie names
        session_cookie=f"session-{cfg.client_id}",
        same_site="lax",
        https_only=False,
    )

    @app.get("/", response_class=HTMLResponse)
    async def home(request: Request) -> Response:
        return TEMPLATES.TemplateResponse(request, "home.html", {"logged_in": signed_in(request)})

    @app.get("/login")
    async def login(request: Request) -> Response:
        verifier = _b64url(secrets.token_bytes(VERIFIER_BYTES))
        state = secrets.token_urlsafe(16)
        request.session["flow"] = {"verifier": verifier, "state": state}
        query = urlencode(
            {
                "response_type": "code",
                "client_id": cfg.client_id,
                "redirect_uri": cfg.redirect_uri,
                "scope": cfg.scope,
                "resource": cfg.resource,
                "state": state,
                "code_challenge": _b64url(hashlib.sha256(verifier.encode()).digest()),
                "code_challenge_method": "S256",
            }
        )
        return RedirectResponse(f"{cfg.issuer}/authorize?{query}", status_code=302)

    @app.get("/callback")
    async def callback(request: Request) -> Response:
        flow = request.session.pop("flow", None)
        params = request.query_params
        if flow is None or params.get("state") != flow["state"]:
            return _fail(request, "State mismatch: possible CSRF, flow rejected.")
        if params.get("iss") != cfg.issuer:  # mix-up defence (RFC 9207)
            return _fail(request, "Unexpected or missing issuer: possible mix-up, flow rejected.")
        if "error" in params:
            return _fail(request, f"Authorization failed: {params.get('error')}")
        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
            response = await client.post(
                cfg.token_url,
                data={
                    "grant_type": "authorization_code",
                    "code": params.get("code", ""),
                    "redirect_uri": cfg.redirect_uri,
                    "client_id": cfg.client_id,
                    "code_verifier": flow["verifier"],
                },
            )
        if response.status_code != 200:
            return _fail(request, f"Token request failed: {response.json().get('error', 'error')}")
        body = response.json()
        request.session["token"] = body["access_token"]
        request.session["id_token"] = body.get("id_token", "")
        request.session["sid"] = _claims(body["access_token"]).get("sid", "")
        return RedirectResponse("/debug", status_code=302)

    @app.get("/debug", response_class=HTMLResponse)
    async def debug(request: Request) -> Response:
        token = request.session.get("token")
        if not signed_in(request) or not token:
            return RedirectResponse("/", status_code=302)
        claims = _claims(token)
        return TEMPLATES.TemplateResponse(
            request, "debug.html", {"claims": json.dumps(claims, indent=2, sort_keys=True)}
        )

    @app.get("/orders", response_class=HTMLResponse)
    async def orders(request: Request) -> Response:
        token = request.session.get("token")
        if not signed_in(request) or not token:
            return RedirectResponse("/", status_code=302)
        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
            response = await client.get(
                f"{cfg.orders_url}/orders", headers={"Authorization": f"Bearer {token}"}
            )
        return TEMPLATES.TemplateResponse(
            request, "orders.html", {"status": response.status_code, "body": response.text}
        )

    @app.post("/logout")
    async def logout(request: Request) -> Response:
        """RP-initiated logout: end the local session, then ask the IdP to end the SSO session."""
        id_token = request.session.get("id_token", "")
        request.session.clear()
        if not id_token:
            return RedirectResponse("/", status_code=303)
        query = urlencode(
            {
                "id_token_hint": id_token,
                "post_logout_redirect_uri": cfg.post_logout_redirect_uri,
                "state": secrets.token_urlsafe(8),
            }
        )
        return RedirectResponse(f"{cfg.issuer}/logout?{query}", status_code=303)

    @app.post("/backchannel-logout")
    async def backchannel_logout(request: Request) -> Response:
        # parsed by hand: Starlette's form parser needs an extra package this app does not ship
        body = parse_qs((await request.body()).decode(errors="replace"))
        claims = await _verify_logout_token(cfg, body.get("logout_token", [""])[0])
        if claims is None:
            return Response(status_code=400, headers={"Cache-Control": "no-store"})
        revoked_sids.add(str(claims["sid"]))
        return Response(status_code=200, headers={"Cache-Control": "no-store"})

    return app


def _fail(request: Request, message: str) -> Response:
    return TEMPLATES.TemplateResponse(request, "error.html", {"message": message}, status_code=400)

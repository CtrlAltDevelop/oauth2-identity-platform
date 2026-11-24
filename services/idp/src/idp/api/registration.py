"""Dynamic Client Registration (RFC 7591) and its management protocol (RFC 7592).

Creating a client needs an initial access token: an admin bearer token with the clients scope.
New clients start `pending` (an admin approves them), so a registration alone grants nothing.
Management uses the per-client registration access token returned once at creation.
"""

import hmac
import json
import secrets
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response
from resource_guard import Principal
from sqlalchemy.ext.asyncio import AsyncSession

from idp.api.admin import problem, require
from idp.api.deps import audit_service, get_session
from idp.domain.entities import AUTH_NONE
from idp.infra.crypto.hashing import sha256_hex
from idp.infra.db import models
from idp.services.admin import AdminError, AdminService, NewClient

router = APIRouter(prefix="/oidc/register")
Db = Annotated[AsyncSession, Depends(get_session)]
Initial = Annotated[Principal, Depends(require("idp:admin:clients"))]
REG_TOKEN_BYTES = 32
NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}
MAX_BODY = 32 * 1024
# RFC 7591 metadata name -> the field we edit
UPDATABLE = {
    "client_name": "name",
    "logo_uri": "logo_uri",
    "client_uri": "homepage_uri",
    "tos_uri": "tos_uri",
    "policy_uri": "policy_uri",
    "redirect_uris": "redirect_uris",
    "post_logout_redirect_uris": "post_logout_redirect_uris",
    "backchannel_logout_uri": "backchannel_logout_uri",
    "initiate_login_uri": "initiate_login_uri",
}


async def _json_body(request: Request) -> dict[str, Any] | None:
    raw = b""
    async for chunk in request.stream():
        raw += chunk
        if len(raw) > MAX_BODY:
            return None
    try:
        body = json.loads(raw or b"{}")
    except ValueError:
        return None
    return body if isinstance(body, dict) else None


def _error(status: int, error: str, description: str) -> JSONResponse:
    return JSONResponse(
        {"error": error, "error_description": description}, status_code=status, headers=NO_STORE
    )


def _metadata(client: models.Client, request: Request) -> dict[str, Any]:
    issuer = request.app.state.settings.issuer
    return {
        "client_id": client.client_id,
        "client_name": client.name,
        "redirect_uris": sorted(r.uri for r in client.redirect_uris),
        "grant_types": client.grant_types,
        "token_endpoint_auth_method": client.token_endpoint_auth_method,
        "scope": " ".join(sorted(link.scope.name for link in client.scopes)),
        "post_logout_redirect_uris": client.post_logout_redirect_uris,
        "backchannel_logout_uri": client.backchannel_logout_uri,
        "registration_client_uri": f"{issuer}/oidc/register/{client.client_id}",
    }


def _new_client(body: dict[str, Any]) -> NewClient:
    method = str(body.get("token_endpoint_auth_method", "client_secret_basic"))
    grants = body.get("grant_types") or ["authorization_code"]
    return NewClient(
        name=str(body.get("client_name") or "")[:200],
        client_type="public" if method == AUTH_NONE else "confidential",
        token_endpoint_auth_method=method,
        grant_types=list(grants),
        redirect_uris=list(body.get("redirect_uris") or []),
        scopes=str(body.get("scope") or "").split(),
        jwks=body.get("jwks"),
        logo_uri=body.get("logo_uri"),
        homepage_uri=body.get("client_uri"),
        tos_uri=body.get("tos_uri"),
        policy_uri=body.get("policy_uri"),
        initiate_login_uri=body.get("initiate_login_uri"),
        post_logout_redirect_uris=body.get("post_logout_redirect_uris"),
        backchannel_logout_uri=body.get("backchannel_logout_uri"),
    )


@router.post("", status_code=201)
async def register(request: Request, db: Db, principal: Initial) -> Response:
    body = await _json_body(request)
    if body is None or not body.get("client_name"):
        return _error(400, "invalid_client_metadata", "A JSON body with client_name is required")
    service = AdminService(db, principal.client_id, audit_service(request, db))
    try:
        client, secret = await service.create_client(_new_client(body))
        loaded = await service.get_client(client.client_id)
    except AdminError as exc:
        return _error(
            exc.status if exc.status != 422 else 400, "invalid_client_metadata", exc.message
        )
    token = secrets.token_urlsafe(REG_TOKEN_BYTES)
    loaded.registration_token_hash = sha256_hex(token)
    payload = {
        **_metadata(loaded, request),
        "registration_access_token": token,  # shown once
        "client_secret_expires_at": 0,  # nosec B105 - RFC 7591: 0 means the secret does not expire
    }
    if secret:
        payload["client_secret"] = secret
    return JSONResponse(payload, status_code=201, headers=NO_STORE)


async def _managed(
    request: Request, db: AsyncSession, client_id: str
) -> tuple[models.Client | None, Response | None]:
    """The client named in the URL, if the bearer token is its registration token."""
    given = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
    try:
        client = await AdminService(db, "registration").get_client(client_id)
    except AdminError:
        client = None
    expected = client.registration_token_hash if client else None
    # same answer for "no such client" and "wrong token": nothing to enumerate
    if client is None or expected is None or not hmac.compare_digest(sha256_hex(given), expected):
        return None, Response(
            status_code=401, headers={"WWW-Authenticate": 'Bearer error="invalid_token"'}
        )
    if client.status in ("deleting", "deleted"):
        return None, Response(
            status_code=401, headers={"WWW-Authenticate": 'Bearer error="invalid_token"'}
        )
    return client, None


@router.get("/{client_id}")
async def read_registration(client_id: str, request: Request, db: Db) -> Response:
    client, failure = await _managed(request, db, client_id)
    if failure is not None or client is None:
        return failure or Response(status_code=401)
    return JSONResponse(_metadata(client, request), headers=NO_STORE)


@router.put("/{client_id}")
async def update_registration(client_id: str, request: Request, db: Db) -> Response:
    client, failure = await _managed(request, db, client_id)
    if failure is not None or client is None:
        return failure or Response(status_code=401)
    body = await _json_body(request)
    if body is None:
        return _error(400, "invalid_client_metadata", "A JSON body is required")
    changes = {UPDATABLE[k]: v for k, v in body.items() if k in UPDATABLE}
    service = AdminService(db, f"registration:{client_id}", audit_service(request, db))
    try:
        await service.update_client(client_id, changes)
        refreshed = await service.get_client(client_id)
    except AdminError as exc:
        return _error(400, "invalid_client_metadata", exc.message)
    return JSONResponse(_metadata(refreshed, request), headers=NO_STORE)


@router.delete("/{client_id}", status_code=204)
async def delete_registration(client_id: str, request: Request, db: Db) -> Response:
    client, failure = await _managed(request, db, client_id)
    if failure is not None or client is None:
        return failure or Response(status_code=401)
    service = AdminService(db, f"registration:{client_id}", audit_service(request, db))
    try:
        await service.start_delete(client_id)
    except AdminError as exc:
        return problem(exc)
    return Response(status_code=204)

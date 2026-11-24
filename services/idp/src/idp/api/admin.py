"""Admin API, stage A (spec §31): clients, resources, scopes. Bearer token with admin scopes."""

import hashlib
import json
from collections.abc import Awaitable, Callable
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from resource_guard import Principal
from sqlalchemy.ext.asyncio import AsyncSession

from idp.api.deps import audit_service, get_session
from idp.infra.db import models
from idp.services.admin import AdminError, AdminService, NewClient

router = APIRouter(prefix="/admin")
READ, CLIENTS = "idp:admin:read", "idp:admin:clients"
MAX_PAGE = 100
MAX_OFFSET = 1_000_000  # also keeps the value inside a database integer
MAX_IDEM_KEY = 128
IDEM_TTL = 24 * 3600
Db = Annotated[AsyncSession, Depends(get_session)]


def require(scope: str) -> Callable[[Request], Awaitable[Principal]]:
    async def dependency(request: Request) -> Principal:
        guard = request.app.state.admin_guard
        principal: Principal = await guard.require_scopes(scope)(request)
        return principal

    return dependency


Reader = Annotated[Principal, Depends(require(READ))]
Writer = Annotated[Principal, Depends(require(CLIENTS))]


class ClientIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=200)
    client_type: str
    token_endpoint_auth_method: str
    grant_types: list[str]
    redirect_uris: list[str] = []
    scopes: list[str]
    client_id: str | None = Field(
        default=None, min_length=3, max_length=128, pattern=r"^[A-Za-z0-9._-]+$"
    )
    jwks: dict[str, Any] | None = None
    first_party: bool = False
    logo_uri: str | None = None
    homepage_uri: str | None = None
    tos_uri: str | None = None
    policy_uri: str | None = None
    initiate_login_uri: str | None = None
    post_logout_redirect_uris: list[str] | None = None
    backchannel_logout_uri: str | None = None
    require_dpop: bool = False
    require_par: bool = False
    mtls_thumbprints: list[str] | None = Field(default=None, max_length=5)
    tenant_id: str = Field(default="default", pattern=r"^[a-z0-9-]{1,64}$")
    require_signed_request: bool = False
    security_profile: str | None = Field(default=None, pattern=r"^fapi2$")


class ResourceIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    identifier: str = Field(min_length=1, max_length=255, pattern=r"^[A-Za-z0-9._:/-]+$")
    name: str = Field(min_length=1, max_length=200)
    access_token_ttl: int | None = Field(default=None, gt=0, le=900)


class ScopeIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=3, max_length=128, pattern=r"^[a-z0-9-]+:[a-z0-9-]+$")
    resource: str
    description: str = Field(default="", max_length=500)
    requires_consent: bool = True
    is_sensitive: bool = False


def client_etag(client: models.Client) -> str:
    """Changes whenever any editable part of the client does (lost-update protection)."""
    body = json.dumps(
        [
            client.status, client.name, client.logo_uri, client.homepage_uri, client.tos_uri,
            client.policy_uri, client.initiate_login_uri, client.backchannel_logout_uri,
            client.post_logout_redirect_uris, client.require_dpop, client.require_par,
            sorted(r.uri for r in client.redirect_uris),
        ],
        sort_keys=True,
    )  # fmt: skip
    return f'"{hashlib.sha256(body.encode()).hexdigest()[:32]}"'


class ClientPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=200)
    logo_uri: str | None = None
    homepage_uri: str | None = None
    tos_uri: str | None = None
    policy_uri: str | None = None
    initiate_login_uri: str | None = None
    redirect_uris: list[str] | None = None
    post_logout_redirect_uris: list[str] | None = None
    backchannel_logout_uri: str | None = None
    require_dpop: bool | None = None
    require_par: bool | None = None


def _client_json(client: models.Client) -> dict[str, Any]:
    return {
        "client_id": client.client_id,
        "name": client.name,
        "client_type": client.client_type,
        "token_endpoint_auth_method": client.token_endpoint_auth_method,
        "grant_types": client.grant_types,
        "redirect_uris": sorted(r.uri for r in client.redirect_uris),
        "scopes": sorted(link.scope.name for link in client.scopes),
        "first_party": client.first_party,
        "status": client.status,
        "tenant_id": client.tenant_id,
        "require_signed_request": client.require_signed_request,
        "security_profile": client.security_profile,
        "require_dpop": client.require_dpop,
        "require_par": client.require_par,
        "post_logout_redirect_uris": client.post_logout_redirect_uris,
        "backchannel_logout_uri": client.backchannel_logout_uri,
    }


def _service(request: Request, db: AsyncSession, principal: Principal) -> AdminService:
    return AdminService(db, actor=principal.client_id, audit=audit_service(request, db))


def problem(exc: AdminError) -> JSONResponse:
    body = {"type": "about:blank", "title": exc.message, "status": exc.status}
    return JSONResponse(body, status_code=exc.status, media_type="application/problem+json")


@router.post("/clients", status_code=201)
async def create_client(
    body: ClientIn, request: Request, db: Db, principal: Writer
) -> JSONResponse:
    idem_key = request.headers.get("idempotency-key")
    store, store_key = request.app.state.challenges, None
    if idem_key:
        if not 1 <= len(idem_key) <= MAX_IDEM_KEY:
            return problem(AdminError(422, "Idempotency-Key must be 1 to 128 characters"))
        store_key = f"idem:{principal.client_id}:{idem_key}"
        seen = await store.get(store_key)
        if seen is not None:  # a retry: same client back, the secret is never shown twice
            replay = await _service(request, db, principal).get_client(seen.decode())
            return JSONResponse(_client_json(replay), headers={"Idempotent-Replay": "true"})
    try:
        client, secret = await _service(request, db, principal).create_client(
            NewClient(**body.model_dump())
        )
        loaded = await _service(request, db, principal).get_client(client.client_id)
    except AdminError as exc:
        return problem(exc)
    if store_key:
        await store.put(store_key, client.client_id.encode(), IDEM_TTL)
    payload = _client_json(loaded)
    if secret:
        payload["client_secret"] = secret  # shown exactly once
    return JSONResponse(payload, status_code=201, headers={"Cache-Control": "no-store"})


@router.get("/clients")
async def list_clients(
    request: Request,
    db: Db,
    principal: Reader,
    status: str | None = None,
    tenant_id: str | None = None,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE)] = 50,
    offset: Annotated[int, Query(ge=0, le=MAX_OFFSET)] = 0,
) -> JSONResponse:
    clients = await _service(request, db, principal).list_clients(status, limit, offset, tenant_id)
    return JSONResponse({"items": [_client_json(c) for c in clients]})


@router.get("/clients/{client_id}")
async def get_client(client_id: str, request: Request, db: Db, principal: Reader) -> JSONResponse:
    try:
        client = await _service(request, db, principal).get_client(client_id)
    except AdminError as exc:
        return problem(exc)
    return JSONResponse(_client_json(client), headers={"ETag": client_etag(client)})


@router.patch("/clients/{client_id}")
async def patch_client(
    client_id: str, body: ClientPatch, request: Request, db: Db, principal: Writer
) -> JSONResponse:
    """Needs `If-Match` with the ETag from a GET: a stale edit gets 412 instead of overwriting."""
    service = _service(request, db, principal)
    expected = request.headers.get("if-match")
    if not expected:
        return problem(AdminError(428, "If-Match is required"))
    try:
        client = await service.get_client(client_id)
        if expected != client_etag(client):
            return problem(AdminError(412, "The client changed since you read it"))
        client = await service.update_client(client_id, body.model_dump(exclude_unset=True))
        client = await service.get_client(client_id)
    except AdminError as exc:
        return problem(exc)
    return JSONResponse(_client_json(client), headers={"ETag": client_etag(client)})


async def _transition(
    action: str, client_id: str, request: Request, db: AsyncSession, p: Principal
) -> JSONResponse:
    try:
        client = await _service(request, db, p).transition(client_id, action)
    except AdminError as exc:
        return problem(exc)
    return JSONResponse(_client_json(await _service(request, db, p).get_client(client.client_id)))


@router.post("/clients/{client_id}/approve")
async def approve(client_id: str, request: Request, db: Db, principal: Writer) -> JSONResponse:
    return await _transition("approve", client_id, request, db, principal)


@router.post("/clients/{client_id}/suspend")
async def suspend(client_id: str, request: Request, db: Db, principal: Writer) -> JSONResponse:
    return await _transition("suspend", client_id, request, db, principal)


@router.post("/clients/{client_id}/resume")
async def resume(client_id: str, request: Request, db: Db, principal: Writer) -> JSONResponse:
    return await _transition("resume", client_id, request, db, principal)


@router.post("/resources", status_code=201)
async def create_resource(
    body: ResourceIn, request: Request, db: Db, principal: Writer
) -> JSONResponse:
    try:
        resource = await _service(request, db, principal).create_resource(
            body.identifier, body.name, body.access_token_ttl
        )
    except AdminError as exc:
        return problem(exc)
    return JSONResponse({"identifier": resource.identifier, "name": resource.name}, status_code=201)


@router.get("/resources")
async def list_resources(request: Request, db: Db, principal: Reader) -> JSONResponse:
    rows = await _service(request, db, principal).list_resources()
    return JSONResponse({"items": [{"identifier": r.identifier, "name": r.name} for r in rows]})


@router.post("/scopes", status_code=201)
async def create_scope(body: ScopeIn, request: Request, db: Db, principal: Writer) -> JSONResponse:
    try:
        scope = await _service(request, db, principal).create_scope(**body.model_dump())
    except AdminError as exc:
        return problem(exc)
    return JSONResponse({"name": scope.name, "resource": body.resource}, status_code=201)


@router.get("/scopes")
async def list_scopes(request: Request, db: Db, principal: Reader) -> JSONResponse:
    items = await _service(request, db, principal).list_scopes()
    return JSONResponse({"items": [{"name": n, "resource": r} for n, r in items]})

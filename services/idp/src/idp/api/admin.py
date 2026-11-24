"""Admin API, stage A (spec §31): clients, resources, scopes. Bearer token with admin scopes."""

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
    try:
        client, secret = await _service(request, db, principal).create_client(
            NewClient(**body.model_dump())
        )
        loaded = await _service(request, db, principal).get_client(client.client_id)
    except AdminError as exc:
        return problem(exc)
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
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> JSONResponse:
    clients = await _service(request, db, principal).list_clients(status, limit, offset)
    return JSONResponse({"items": [_client_json(c) for c in clients]})


@router.get("/clients/{client_id}")
async def get_client(client_id: str, request: Request, db: Db, principal: Reader) -> JSONResponse:
    try:
        return JSONResponse(
            _client_json(await _service(request, db, principal).get_client(client_id))
        )
    except AdminError as exc:
        return problem(exc)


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

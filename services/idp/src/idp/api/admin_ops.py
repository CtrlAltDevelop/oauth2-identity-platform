"""Admin API, stage C (spec §31.3): audit, sessions, keys, users, policies, approvals, lifecycle.

Same services as the panel. Destructive calls that need a second person answer 202 with an
approval id; another admin decides it at /admin/approvals/{id}/approve.
"""

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from resource_guard import Principal
from sqlalchemy.ext.asyncio import AsyncSession

from idp.api.admin import MAX_PAGE, Db, Reader, Writer, problem, require
from idp.api.deps import (
    approval_service,
    audit_service,
    get_session,
    session_service,
    webhook_service,
)
from idp.infra.db.repos_admin import (
    ApprovalRepository,
    AuditRepository,
    UserAdminRepository,
)
from idp.infra.db.repos_auth import SessionRepository
from idp.infra.db.repos_flows import ExchangePolicyRepository
from idp.infra.db.repositories import KeyRepository
from idp.services.admin import AdminError, AdminService, validate_redirect_uri
from idp.services.admin_actions import ApprovalError, Outcome
from idp.services.panel import collect_stats

router = APIRouter(prefix="/admin")
MAX_SEQ = 2**62  # audit sequence numbers fit a signed 64-bit column
KEYS, USERS, APPROVE = "idp:admin:keys", "idp:admin:users", "idp:admin:approve"
KeyAdmin = Annotated[Principal, Depends(require(KEYS))]
UserAdmin = Annotated[Principal, Depends(require(USERS))]
Approver = Annotated[Principal, Depends(require(APPROVE))]
_ = get_session


class PolicyIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    actor_client_id: str = Field(min_length=1, max_length=128)
    audience: str = Field(min_length=1, max_length=255)
    scopes: list[str] = Field(min_length=1)
    requires_subject_scopes: list[str] = []


def _problem(status: int, message: str) -> JSONResponse:
    return problem(AdminError(status, message))


async def _submit(
    request: Request, db: AsyncSession, principal: Principal, action: str, payload: dict[str, Any]
) -> JSONResponse:
    try:
        outcome: Outcome = await approval_service(request, db, principal.client_id).submit(
            action, payload, principal.client_id
        )
    except ApprovalError as exc:
        return _problem(exc.status, exc.message)
    if outcome.executed:
        return JSONResponse({"status": "done", "message": outcome.message})
    return JSONResponse(
        {"status": "pending_approval", "approval_id": str(outcome.approval_id)}, status_code=202
    )


@router.get("/stats")
async def stats(db: Db, principal: Reader) -> JSONResponse:
    s = await collect_stats(db)
    return JSONResponse(
        {
            "clients_by_status": s.clients_by_status,
            "live_sessions": s.live_sessions,
            "users": s.users,
            "audit_rows": s.audit_rows,
        }
    )


@router.get("/audit")
async def audit(  # noqa: PLR0913
    db: Db,
    principal: Reader,
    action: str | None = None,
    actor: str | None = None,
    limit: Annotated[int, Query(ge=1, le=MAX_PAGE)] = 50,
    before: Annotated[int | None, Query(ge=1, le=MAX_SEQ)] = None,
) -> JSONResponse:
    rows = await AuditRepository(db).search(action, actor, limit, before)
    items = [
        {
            "seq": r.seq,
            "ts": r.ts.isoformat(),
            "actor": f"{r.actor_type}:{r.actor_id}",
            "action": r.action,
            "target": f"{r.target_type}:{r.target_id}" if r.target_type else None,
            "outcome": r.outcome,
        }
        for r in rows
    ]
    return JSONResponse(
        {"items": items, "next_before": rows[-1].seq if len(rows) == limit else None}
    )


@router.get("/audit/verify")
async def audit_verify(request: Request, db: Db, principal: Reader) -> JSONResponse:
    status = await audit_service(request, db).verify()
    return JSONResponse({"ok": status.ok, "rows": status.rows, "broken_at": status.broken_at})


@router.get("/sessions")
async def sessions(db: Db, principal: Reader) -> JSONResponse:
    live = await SessionRepository(db).list_all_live(MAX_PAGE)
    items = [
        {"sid": s.id, "user_id": str(s.user_id), "acr": s.acr, "ip": s.ip,
         "last_seen_at": s.last_seen_at.isoformat()}
        for s in live
    ]  # fmt: skip
    return JSONResponse({"items": items})


@router.post("/sessions/{sid}/revoke")
async def revoke_session(sid: str, request: Request, db: Db, principal: UserAdmin) -> JSONResponse:
    ended = await session_service(request, db).end(
        sid, "admin_revoked", ("admin", principal.client_id)
    )
    return JSONResponse({"revoked": ended})


@router.get("/keys")
async def keys(db: Db, principal: Reader) -> JSONResponse:
    rows = await KeyRepository(db).list_all()
    items = [
        {"kid": k.kid, "alg": k.alg, "status": k.status,
         "not_before": k.not_before.isoformat(),
         "not_after": k.not_after.isoformat() if k.not_after else None}
        for k in rows
    ]  # fmt: skip
    return JSONResponse({"items": items})  # no private material, ever


@router.post("/keys/rotate")
async def rotate_keys(request: Request, db: Db, principal: KeyAdmin) -> JSONResponse:
    return await _submit(request, db, principal, "keys.rotate", {})


@router.post("/keys/{kid}/revoke")
async def revoke_key(kid: str, request: Request, db: Db, principal: KeyAdmin) -> JSONResponse:
    return await _submit(request, db, principal, "keys.revoke", {"kid": kid})


@router.get("/exchange-policies")
async def policies(db: Db, principal: Reader) -> JSONResponse:
    rules = await ExchangePolicyRepository(db).list_all()
    items = [
        {"actor_client_id": r.actor_client_id, "audience": r.allowed_audience,
         "scopes": sorted(r.allowed_scopes),
         "requires_subject_scopes": sorted(r.requires_subject_scopes)}
        for r in rules
    ]  # fmt: skip
    return JSONResponse({"items": items})


@router.post("/exchange-policies")
async def create_policy(
    body: PolicyIn, request: Request, db: Db, principal: Writer
) -> JSONResponse:
    return await _submit(request, db, principal, "exchange_policy.create", body.model_dump())


@router.delete("/exchange-policies")
async def delete_policy(
    actor_client_id: str, audience: str, request: Request, db: Db, principal: Writer
) -> JSONResponse:
    payload = {"actor_client_id": actor_client_id, "audience": audience}
    return await _submit(request, db, principal, "exchange_policy.delete", payload)


@router.get("/users")
async def users(db: Db, principal: Reader, q: str | None = None) -> JSONResponse:
    rows = await UserAdminRepository(db).search(q, MAX_PAGE)
    items = [
        {"id": str(u.id), "email": u.email, "email_verified": u.email_verified, "status": u.status}
        for u in rows
    ]  # never the password hash
    return JSONResponse({"items": items})


@router.post("/users/{user_id}/{action}")
async def user_action(
    user_id: uuid.UUID, action: str, request: Request, db: Db, principal: UserAdmin
) -> JSONResponse:
    mapped = {"lock": "user.lock", "unlock": "user.unlock", "logout": "user.logout"}
    if action not in mapped:
        return _problem(404, "unknown action")
    return await _submit(request, db, principal, mapped[action], {"user_id": str(user_id)})


@router.post("/users/{user_id}/mfa/reset")
async def mfa_reset(
    user_id: uuid.UUID, request: Request, db: Db, principal: UserAdmin
) -> JSONResponse:
    return await _submit(request, db, principal, "user.mfa_reset", {"user_id": str(user_id)})


@router.post("/clients/{client_id}/secret/rotate")
async def rotate_secret(
    client_id: str, request: Request, db: Db, principal: Writer
) -> JSONResponse:
    try:
        secret = await AdminService(
            db, principal.client_id, audit_service(request, db)
        ).rotate_secret(client_id)
    except AdminError as exc:
        return problem(exc)
    return JSONResponse({"client_secret": secret}, headers={"Cache-Control": "no-store"})


@router.post("/clients/{client_id}/restore")
async def restore_client(
    client_id: str, request: Request, db: Db, principal: Writer
) -> JSONResponse:
    try:
        await AdminService(db, principal.client_id, audit_service(request, db)).transition(
            client_id, "restore"
        )
    except AdminError as exc:
        return problem(exc)
    return JSONResponse({"status": "suspended"})


@router.delete("/clients/{client_id}")
async def delete_client(
    client_id: str, request: Request, db: Db, principal: Writer, dry_run: bool = False
) -> JSONResponse:
    service = AdminService(db, principal.client_id, audit_service(request, db))
    try:
        client = await service.get_client(client_id)
        if dry_run:
            return JSONResponse(
                {"dry_run": True, "would_revoke": await service.blast_radius(client_id)}
            )
    except AdminError as exc:
        return problem(exc)
    payload = {"client_id": client_id, "first_party": client.first_party}
    return await _submit(request, db, principal, "client.delete", payload)


@router.get("/approvals")
async def approvals(db: Db, principal: Reader) -> JSONResponse:
    rows = await ApprovalRepository(db).list_recent(MAX_PAGE)
    items = [
        {"id": str(a.id), "action": a.action, "requested_by": a.requested_by, "status": a.status,
         "expires_at": a.expires_at.isoformat()}
        for a in rows
    ]  # fmt: skip
    return JSONResponse({"items": items})


@router.post("/approvals/{approval_id}/{decision}")
async def decide(
    approval_id: uuid.UUID, decision: str, request: Request, db: Db, principal: Approver
) -> JSONResponse:
    if decision not in ("approve", "reject"):
        return _problem(404, "unknown decision")
    try:
        message = await approval_service(request, db, principal.client_id).decide(
            approval_id, principal.client_id, decision == "approve"
        )
    except ApprovalError as exc:
        return _problem(exc.status, exc.message)
    return JSONResponse({"status": decision + "d", "message": message})


class WebhookIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(max_length=2048)
    events: list[str] = Field(min_length=1)


@router.get("/webhooks")
async def webhooks(request: Request, db: Db, principal: Reader) -> JSONResponse:
    rows = await webhook_service(request, db).list_endpoints()
    items = [{"id": str(w.id), "url": w.url, "events": w.events, "active": w.active} for w in rows]
    return JSONResponse({"items": items})  # never the secret


@router.post("/webhooks", status_code=201)
async def create_webhook(
    body: WebhookIn, request: Request, db: Db, principal: Writer
) -> JSONResponse:
    try:
        validate_redirect_uri(body.url)  # https, or http on loopback
        endpoint_id, secret = await webhook_service(request, db).register(
            body.url, body.events, principal.client_id
        )
    except AdminError as exc:
        return problem(exc)
    except ValueError as exc:
        return _problem(422, str(exc))
    await audit_service(request, db).record(
        "webhook.created", ("admin", principal.client_id), target=("webhook", str(endpoint_id))
    )
    return JSONResponse(
        {"id": str(endpoint_id), "secret": secret},
        status_code=201,
        headers={"Cache-Control": "no-store"},
    )


@router.delete("/webhooks/{endpoint_id}", status_code=204)
async def delete_webhook(
    endpoint_id: uuid.UUID, request: Request, db: Db, principal: Writer
) -> JSONResponse:
    if not await webhook_service(request, db).delete(endpoint_id):
        return _problem(404, "no such webhook")
    return JSONResponse(None, status_code=204)

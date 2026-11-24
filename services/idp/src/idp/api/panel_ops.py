"""Admin Panel, stage C pages: keys, users, exchange policies, approvals, app delete/rotate.

Every change here is a POST with CSRF, needs a sign-in from the last 5 minutes (step-up,
spec §29.1) and goes through the same approval rules as the Admin API.
"""

import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from sqlalchemy.ext.asyncio import AsyncSession

from idp.api.deps import approval_service, audit_service, get_session
from idp.api.panel import EXPIRED, denied_response, require_admin
from idp.api.web_common import error_page
from idp.domain.entities import SsoSession, User
from idp.infra.db.repos_admin import ApprovalRepository, UserAdminRepository
from idp.infra.db.repos_flows import ExchangePolicyRepository
from idp.infra.db.repositories import KeyRepository
from idp.services.admin import AdminError, AdminService
from idp.services.admin_actions import ApprovalError
from idp.services.panel import is_fresh
from idp.web.support import read_form, render

router = APIRouter(prefix="/panel")
Db = Annotated[AsyncSession, Depends(get_session)]
STEP_UP = "Sign in again to confirm this action (it needs a recent sign-in)."
USER_ACTIONS = {"lock": "user.lock", "unlock": "user.unlock", "logout": "user.logout"}


async def _guarded_post(
    request: Request, db: AsyncSession
) -> tuple[User, SsoSession, dict[str, str]] | Response:
    """Admin + CSRF form + fresh sign-in, or the response that explains what is missing."""
    admin = await require_admin(request, db)
    if (denied := denied_response(admin)) is not None:
        return denied
    user, session = admin  # type: ignore[misc]
    form = await read_form(request)
    if form is None:
        return error_page(request, EXPIRED, 403)
    if not is_fresh(session.auth_time):
        return error_page(request, STEP_UP, 403)
    return user, session, form


def _done(request: Request, title: str, text: str, status: int = 200) -> Response:
    return render(request, "panel_done.html", {"title": title, "text": text}, status)


async def _submit(
    request: Request, db: AsyncSession, user: User, action: str, payload: dict[str, Any]
) -> Response:
    try:
        outcome = await approval_service(request, db, str(user.id)).submit(
            action, payload, str(user.id)
        )
    except ApprovalError as exc:
        return _done(request, "Not done", exc.message, exc.status)
    if outcome.executed:
        return _done(request, "Done", outcome.message)
    return _done(request, "Waiting for approval", outcome.message)


@router.get("/keys")
async def keys(request: Request, db: Db) -> Response:
    admin = await require_admin(request, db)
    if (denied := denied_response(admin)) is not None:
        return denied
    return render(request, "panel_keys.html", {"keys": await KeyRepository(db).list_all()})


@router.post("/keys/rotate")
async def rotate_keys(request: Request, db: Db) -> Response:
    guarded = await _guarded_post(request, db)
    if isinstance(guarded, Response):
        return guarded
    return await _submit(request, db, guarded[0], "keys.rotate", {})


@router.post("/keys/{kid}/revoke")
async def revoke_key(kid: str, request: Request, db: Db) -> Response:
    guarded = await _guarded_post(request, db)
    if isinstance(guarded, Response):
        return guarded
    return await _submit(request, db, guarded[0], "keys.revoke", {"kid": kid})


@router.get("/users")
async def users(request: Request, db: Db) -> Response:
    admin = await require_admin(request, db)
    if (denied := denied_response(admin)) is not None:
        return denied
    query = request.query_params.get("q") or None
    rows = await UserAdminRepository(db).search(query, 100)
    return render(request, "panel_users.html", {"users": rows, "q": query or ""})


@router.post("/users/{user_id}/{action}")
async def user_action(user_id: uuid.UUID, action: str, request: Request, db: Db) -> Response:
    guarded = await _guarded_post(request, db)
    if isinstance(guarded, Response):
        return guarded
    mapped = "user.mfa_reset" if action == "mfa-reset" else USER_ACTIONS.get(action)
    if mapped is None:
        return error_page(request, "Unknown action.", 404)
    return await _submit(request, db, guarded[0], mapped, {"user_id": str(user_id)})


@router.get("/policies")
async def policies(request: Request, db: Db) -> Response:
    admin = await require_admin(request, db)
    if (denied := denied_response(admin)) is not None:
        return denied
    rules = await ExchangePolicyRepository(db).list_all()
    return render(request, "panel_policies.html", {"rules": rules})


@router.post("/policies/create")
async def policy_create(request: Request, db: Db) -> Response:
    guarded = await _guarded_post(request, db)
    if isinstance(guarded, Response):
        return guarded
    form = guarded[2]
    scopes = sorted(set(form.get("scopes", "").split()))
    if not form.get("actor_client_id") or not form.get("audience") or not scopes:
        return error_page(request, "Fill in the client, the audience and at least one scope.")
    payload = {
        "actor_client_id": form["actor_client_id"],
        "audience": form["audience"],
        "scopes": scopes,
    }
    return await _submit(request, db, guarded[0], "exchange_policy.create", payload)


@router.post("/policies/delete")
async def policy_delete(request: Request, db: Db) -> Response:
    guarded = await _guarded_post(request, db)
    if isinstance(guarded, Response):
        return guarded
    form = guarded[2]
    payload = {
        "actor_client_id": form.get("actor_client_id", ""),
        "audience": form.get("audience", ""),
    }
    return await _submit(request, db, guarded[0], "exchange_policy.delete", payload)


@router.get("/approvals")
async def approvals(request: Request, db: Db) -> Response:
    admin = await require_admin(request, db)
    if (denied := denied_response(admin)) is not None:
        return denied
    rows = await ApprovalRepository(db).list_recent(50)
    return render(request, "panel_approvals.html", {"rows": rows, "me": str(admin[0].id)})  # type: ignore[index]


@router.post("/approvals/{approval_id}/{decision}")
async def decide(approval_id: uuid.UUID, decision: str, request: Request, db: Db) -> Response:
    guarded = await _guarded_post(request, db)
    if isinstance(guarded, Response):
        return guarded
    if decision not in ("approve", "reject"):
        return error_page(request, "Unknown decision.", 404)
    user = guarded[0]
    try:
        message = await approval_service(request, db, str(user.id)).decide(
            approval_id, str(user.id), decision == "approve"
        )
    except ApprovalError as exc:
        return _done(request, "Not done", exc.message, exc.status)
    return _done(request, "Done", message)


@router.get("/apps/{client_id}/delete")
async def delete_preview(client_id: str, request: Request, db: Db) -> Response:
    """Dry run first: say what the delete would cut off before anyone confirms it."""
    admin = await require_admin(request, db)
    if (denied := denied_response(admin)) is not None:
        return denied
    service = AdminService(db, "panel")
    try:
        client = await service.get_client(client_id)
    except AdminError:
        return error_page(request, "No such app.", 404)
    context = {"client": client, "radius": await service.blast_radius(client_id)}
    return render(request, "panel_app_delete.html", context)


@router.post("/apps/{client_id}/delete")
async def delete_confirm(client_id: str, request: Request, db: Db) -> Response:
    guarded = await _guarded_post(request, db)
    if isinstance(guarded, Response):
        return guarded
    try:
        client = await AdminService(db, "panel").get_client(client_id)
    except AdminError:
        return error_page(request, "No such app.", 404)
    payload = {"client_id": client_id, "first_party": client.first_party}
    return await _submit(request, db, guarded[0], "client.delete", payload)


@router.post("/apps/{client_id}/rotate-secret")
async def rotate_secret(client_id: str, request: Request, db: Db) -> Response:
    guarded = await _guarded_post(request, db)
    if isinstance(guarded, Response):
        return guarded
    user = guarded[0]
    try:
        secret = await AdminService(db, str(user.id), audit_service(request, db)).rotate_secret(
            client_id
        )
    except AdminError as exc:
        return error_page(request, exc.message, exc.status)
    return render(request, "panel_secret.html", {"secret": secret, "client_id": client_id})

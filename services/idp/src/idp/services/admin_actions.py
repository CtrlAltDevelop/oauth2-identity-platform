"""Destructive admin actions and the two-person rule around them (spec §29.1, §31.3).

`AdminActions.run` does the work; `ApprovalService` decides whether a second person must
agree first. The same code backs the Admin API and the panel, so the rule exists once.
"""

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from idp.domain.entities import ExchangePolicyRule
from idp.infra.db.repos_admin import ApprovalRepository, UserAdminRepository
from idp.infra.db.repos_flows import ExchangePolicyRepository
from idp.infra.denylist import Denylist
from idp.services.admin import AdminError, AdminService
from idp.services.audit import AuditService
from idp.services.keys import KeyService
from idp.services.sessions import SessionService
from idp.services.webhooks import WebhookService

APPROVAL_TTL = timedelta(hours=24)
TWO_PERSON = frozenset(
    {
        "keys.rotate",
        "keys.revoke",
        "exchange_policy.create",
        "exchange_policy.delete",
        "user.mfa_reset",
    }
)
CLIENT_DENY_SECONDS = 900  # longest an already-issued access token can live


class ApprovalError(Exception):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status, self.message = status, message


@dataclass(frozen=True)
class Outcome:
    executed: bool
    message: str
    approval_id: uuid.UUID | None = None


class AdminActions:
    def __init__(  # noqa: PLR0913 - collaborators are explicit
        self,
        admin: AdminService,
        keys: KeyService,
        policies: ExchangePolicyRepository,
        users: UserAdminRepository,
        sessions: SessionService,
        denylist: Denylist,
        audit: AuditService,
        webhooks: WebhookService | None = None,
    ) -> None:
        self._webhooks = webhooks
        self._admin, self._keys, self._policies, self._users = admin, keys, policies, users
        self._sessions, self._denylist, self._audit = sessions, denylist, audit

    async def run(self, action: str, payload: dict[str, Any], actor: str) -> str:
        handler = {
            "keys.rotate": self._rotate_keys,
            "keys.revoke": self._revoke_key,
            "exchange_policy.create": self._policy_create,
            "exchange_policy.delete": self._policy_delete,
            "user.mfa_reset": self._mfa_reset,
            "user.lock": self._lock,
            "user.unlock": self._unlock,
            "user.logout": self._logout,
            "client.delete": self._client_delete,
        }.get(action)
        if handler is None:
            raise ApprovalError(422, f"unknown action {action}")
        message = await handler(payload, actor)
        await self._audit.record(
            action,
            ("admin", actor),
            details={
                "via": "admin",
                **{
                    k: v
                    for k, v in payload.items()
                    if k in ("kid", "audience", "actor_client_id", "client_id", "user_id")
                },
            },
        )
        return message

    async def _rotate_keys(self, payload: dict[str, Any], actor: str) -> str:
        key = await self._keys.rotate()
        if self._webhooks is not None:
            await self._webhooks.emit("key.rotated", {"kid": key.kid})
        return f"New signing key {key.kid} is active."

    async def _revoke_key(self, payload: dict[str, Any], actor: str) -> str:
        if not await self._keys.revoke(str(payload["kid"])):
            raise ApprovalError(404, "no such key")
        return "Key revoked and removed from the JWKS."

    async def _policy_create(self, payload: dict[str, Any], actor: str) -> str:
        rule = ExchangePolicyRule(
            str(payload["actor_client_id"]),
            str(payload["audience"]),
            frozenset(payload["scopes"]),
            frozenset(payload.get("requires_subject_scopes") or []),
        )
        if not await self._policies.add(rule):
            raise ApprovalError(409, "that policy already exists")
        return "Exchange policy created."

    async def _policy_delete(self, payload: dict[str, Any], actor: str) -> str:
        if not await self._policies.delete(
            str(payload["actor_client_id"]), str(payload["audience"])
        ):
            raise ApprovalError(404, "no such policy")
        return "Exchange policy deleted."

    async def _mfa_reset(self, payload: dict[str, Any], actor: str) -> str:
        user_id = uuid.UUID(str(payload["user_id"]))
        await self._users.wipe_second_factors(user_id)
        await self._sessions.end_all(user_id, "mfa_reset", ("admin", actor))
        return "Second factors removed and all sessions ended."

    async def _lock(self, payload: dict[str, Any], actor: str) -> str:
        user_id = uuid.UUID(str(payload["user_id"]))
        if not await self._users.set_status(user_id, "locked"):
            raise ApprovalError(404, "no such user")
        await self._sessions.end_all(user_id, "admin_lock", ("admin", actor))
        return "User locked and signed out."

    async def _unlock(self, payload: dict[str, Any], actor: str) -> str:
        if not await self._users.set_status(uuid.UUID(str(payload["user_id"])), "active"):
            raise ApprovalError(404, "no such user")
        return "User unlocked."

    async def _logout(self, payload: dict[str, Any], actor: str) -> str:
        count = await self._sessions.end_all(
            uuid.UUID(str(payload["user_id"])), "admin_logout", ("admin", actor)
        )
        return f"Ended {count} session(s)."

    async def _client_delete(self, payload: dict[str, Any], actor: str) -> str:
        client_id = str(payload["client_id"])
        try:
            await self._admin.start_delete(client_id)
        except AdminError as exc:
            raise ApprovalError(exc.status, exc.message) from exc
        await self._denylist.deny(f"deny:client:{client_id}", CLIENT_DENY_SECONDS)
        if self._webhooks is not None:
            await self._webhooks.emit("client.deleted", {"client_id": client_id})
        return "App deleted (restorable for 7 days). Its tokens stop working now."


class ApprovalService:
    def __init__(
        self, repo: ApprovalRepository, actions: AdminActions, audit: AuditService
    ) -> None:
        self._repo, self._actions, self._audit = repo, actions, audit

    async def submit(self, action: str, payload: dict[str, Any], requester: str) -> Outcome:
        needs_second = action in TWO_PERSON or (
            action == "client.delete" and bool(payload.get("first_party"))
        )
        if not needs_second:
            return Outcome(True, await self._actions.run(action, payload, requester))
        row = await self._repo.create(action, payload, requester, datetime.now(UTC) + APPROVAL_TTL)
        await self._audit.record(
            "approval.requested",
            ("admin", requester),
            details={"action": action},
            target=("approval", str(row.id)),
        )
        return Outcome(False, "Waiting for a second admin to approve.", row.id)

    async def decide(self, approval_id: uuid.UUID, decider: str, approve: bool) -> str:
        row = await self._repo.get(approval_id)
        if row is None:
            raise ApprovalError(404, "no such request")
        if row.requested_by == decider:
            raise ApprovalError(403, "You cannot decide your own request.")
        status = "approved" if approve else "rejected"
        if not await self._repo.decide(approval_id, status, decider, datetime.now(UTC)):
            raise ApprovalError(409, "This request is no longer pending.")
        await self._audit.record(
            f"approval.{status}",
            ("admin", decider),
            target=("approval", str(approval_id)),
            details={"action": row.action, "requested_by": row.requested_by},
        )
        if not approve:
            return "Request rejected."
        return await self._actions.run(row.action, dict(row.payload), decider)

"""User data export and erasure (spec §30 E8, GDPR style access and erasure).

Export is everything we hold about the person in one JSON document. Erasure removes
credentials, grants, sessions and the identifying fields, keeping only an inert row (so audit
references stay valid). Audit rows are not rewritten (that would break the hash chain); they hold
ids and hashed identifiers, never the address.
"""

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from idp.infra.db import models
from idp.infra.db.repos_admin import UserAdminRepository
from idp.services.audit import AuditService
from idp.services.sessions import SessionService
from idp.services.webhooks import WebhookService

EXPORT_AUDIT_LIMIT = 1000


class PrivacyService:
    def __init__(
        self,
        db: AsyncSession,
        sessions: SessionService,
        audit: AuditService,
        webhooks: WebhookService,
    ) -> None:
        self._db, self._sessions, self._audit, self._webhooks = db, sessions, audit, webhooks

    async def export(self, user_id: uuid.UUID) -> dict[str, Any]:
        user = await self._db.get(models.User, user_id)
        if user is None:
            return {}
        consents = (
            await self._db.execute(
                select(models.Consent, models.Client.name)
                .join(models.Client, models.Client.id == models.Consent.client_pk)
                .where(models.Consent.user_id == user_id)
            )
        ).all()
        sessions = (
            await self._db.execute(select(models.Session).where(models.Session.user_id == user_id))
        ).scalars()
        passkeys = (
            await self._db.execute(
                select(models.WebauthnCredential).where(
                    models.WebauthnCredential.user_id == user_id
                )
            )
        ).scalars()
        totp = (
            await self._db.execute(
                select(models.TotpCredential).where(models.TotpCredential.user_id == user_id)
            )
        ).scalar_one_or_none()
        audit = (
            await self._db.execute(
                select(models.AuditLog)
                .where(models.AuditLog.actor_id == str(user_id))
                .order_by(models.AuditLog.seq.desc())
                .limit(EXPORT_AUDIT_LIMIT)
            )
        ).scalars()
        return {
            "exported_at": datetime.now(UTC).isoformat(),
            "profile": {
                "id": str(user.id), "email": user.email, "email_verified": user.email_verified,
                "display_name": user.display_name, "tenant": user.tenant_id,
                "created_at": user.created_at.isoformat(), "status": user.status,
            },
            "consents": [
                {"app": name, "scopes": c.scopes, "granted_at": c.granted_at.isoformat(),
                 "revoked_at": c.revoked_at.isoformat() if c.revoked_at else None}
                for c, name in consents
            ],
            "sessions": [
                {"ip": s.ip, "user_agent": s.user_agent, "created_at": s.created_at.isoformat(),
                 "revoked": s.revoked_at is not None, "level": s.acr}
                for s in sessions
            ],
            "second_factors": {
                "authenticator_app": totp is not None and totp.confirmed_at is not None,
                "passkeys": [
                    {"name": p.name, "created_at": p.created_at.isoformat()} for p in passkeys
                ],
            },
            "activity": [
                {"time": a.ts.isoformat(), "action": a.action, "outcome": a.outcome} for a in audit
            ],
        }  # fmt: skip

    async def erase(self, user_id: uuid.UUID) -> None:
        await self._sessions.end_all(user_id, "account_erased", ("user", str(user_id)))
        await UserAdminRepository(self._db).wipe_second_factors(user_id)
        for model in (models.Consent, models.EmailToken, models.RefreshToken):
            await self._db.execute(delete(model).where(model.user_id == user_id))
        await self._db.execute(
            delete(models.ExternalIdentity).where(models.ExternalIdentity.user_id == user_id)
        )
        user = await self._db.get(models.User, user_id)
        if user is not None:
            user.email = f"deleted-{user_id.hex}@invalid.example"
            user.display_name = ""
            user.password_hash = None
            user.status = "deleted"
            user.email_verified = False
        await self._audit.record(
            "user.erased", ("user", str(user_id)), target=("user", str(user_id))
        )
        await self._webhooks.emit("user.deleted", {"user_id": str(user_id)})

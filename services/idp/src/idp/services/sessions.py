"""Ending sessions: one, all, or one app's access (spec §10.7, §12.3)."""

import secrets
import time
import uuid
from datetime import UTC, datetime
from typing import Any

from idp.infra.backchannel import BackchannelNotifier
from idp.infra.db.repos_admin import ClientSessionRepository
from idp.infra.db.repos_auth import ConsentRepository, RefreshTokenRepository, SessionRepository
from idp.infra.db.repositories import ClientRepository
from idp.infra.denylist import Denylist, sid_key
from idp.services.audit import AuditService
from idp.services.keys import KeyService
from idp.services.webhooks import WebhookService

SID_DENY_SECONDS = 900  # longest an access token can outlive its session
LOGOUT_TOKEN_TTL = 120
LOGOUT_TOKEN_TYP = "logout+jwt"  # noqa: S105  # nosec B105 - JWT media type, not a secret
BACKCHANNEL_EVENT = "http://schemas.openid.net/event/backchannel-logout"


class SessionService:
    def __init__(  # noqa: PLR0913 - collaborators are explicit
        self,
        sessions: SessionRepository,
        refresh: RefreshTokenRepository,
        client_sessions: ClientSessionRepository,
        clients: ClientRepository,
        denylist: Denylist,
        keys: KeyService,
        notifier: BackchannelNotifier,
        audit: AuditService,
        issuer: str,
        webhooks: WebhookService | None = None,
    ) -> None:
        self._webhooks = webhooks
        self._sessions, self._refresh, self._client_sessions = sessions, refresh, client_sessions
        self._clients, self._denylist, self._keys = clients, denylist, keys
        self._notifier, self._audit, self._issuer = notifier, audit, issuer

    async def end(self, sid: str, reason: str, actor: tuple[str, str]) -> bool:
        """Revoke the session, its refresh tokens and its access tokens, then tell the apps."""
        now = datetime.now(UTC)
        info = await self._sessions.get_info(sid)
        if info is None or not await self._sessions.is_live(sid, now):
            return False
        await self._sessions.revoke(sid, now)
        await self._refresh.revoke_for_session(sid, now)
        await self._denylist.deny(sid_key(sid), SID_DENY_SECONDS)
        client_ids = await self._client_sessions.clients_of(sid)
        await self._client_sessions.revoke_session(sid, now)
        deliveries = await self._logout_tokens(sid, info.user_id, client_ids)
        await self._audit.record(
            "session.ended",
            actor,
            target=("session", sid),
            session_id=sid,
            details={"reason": reason, "apps": len(client_ids)},
        )
        self._notifier.dispatch(deliveries)
        if self._webhooks is not None:
            await self._webhooks.emit("session.revoked", {"sid": sid, "reason": reason})
        return True

    async def end_all(self, user_id: uuid.UUID, reason: str, actor: tuple[str, str]) -> int:
        now = datetime.now(UTC)
        live = await self._sessions.list_live(user_id, now)
        for info in live:
            await self.end(info.id, reason, actor)
        await self._refresh.revoke_for_user(user_id, now)
        return len(live)

    async def remove_app_access(
        self, user_id: uuid.UUID, client_pk: uuid.UUID, client_id: str, consents: ConsentRepository
    ) -> None:
        now = datetime.now(UTC)
        await consents.revoke(user_id, client_pk, now)
        await self._refresh.revoke_for_user_client(user_id, client_id, now)
        await self._client_sessions.revoke_user_client(user_id, client_id, now)
        await self._audit.record(
            "consent.revoked",
            ("user", str(user_id)),
            target=("client", client_id),
            client_id=client_id,
        )

    async def _logout_tokens(
        self, sid: str, user_id: uuid.UUID, client_ids: list[str]
    ) -> list[tuple[str, str, str]]:
        deliveries = []
        for client_id in client_ids:
            client = await self._clients.get_by_client_id(client_id)
            if client is None or not client.backchannel_logout_uri:
                continue
            claims: dict[str, Any] = {
                "iss": self._issuer,
                "aud": client_id,
                "iat": int(time.time()),
                "exp": int(time.time()) + LOGOUT_TOKEN_TTL,
                "jti": secrets.token_urlsafe(16),
                "sub": str(user_id),
                "sid": sid,
                "events": {BACKCHANNEL_EVENT: {}},
            }
            token = await self._keys.sign_jwt(claims, LOGOUT_TOKEN_TYP)
            deliveries.append((client_id, client.backchannel_logout_uri, token))
        return deliveries

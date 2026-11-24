"""Append-only audit trail with a hash chain (spec §7.1, §17.2).

Each row's hash covers the previous hash plus its own fields, so changing, deleting or
re-ordering any row is detectable by `verify`. Secrets never go into `details`.
"""

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from idp.infra.db import models
from idp.infra.db.repos_admin import AuditRepository
from idp.infra.db.repositories import aware

GENESIS = "0" * 64
FORBIDDEN_DETAIL_KEYS = ("password", "secret", "token", "code", "refresh_token", "client_secret")


@dataclass(frozen=True)
class ChainStatus:
    ok: bool
    rows: int
    broken_at: int | None


def _digest(prev_hash: str, row: models.AuditLog) -> str:
    body = {
        "prev": prev_hash,
        "ts": aware(row.ts).isoformat(),
        "actor_type": row.actor_type,
        "actor_id": row.actor_id,
        "action": row.action,
        "target_type": row.target_type,
        "target_id": row.target_id,
        "client_id": row.client_id,
        "session_id": row.session_id,
        "ip": row.ip,
        "user_agent": row.user_agent,
        "outcome": row.outcome,
        "details": row.details,
    }
    return hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _clean(details: dict[str, Any] | None) -> dict[str, Any]:
    return {
        k: v
        for k, v in (details or {}).items()
        if not any(word in k.lower() for word in FORBIDDEN_DETAIL_KEYS)
    }


class AuditService:
    def __init__(self, repo: AuditRepository, ip: str | None = None, user_agent: str | None = None):
        self._repo, self._ip, self._ua = repo, ip, (user_agent or "")[:512] or None

    async def record(  # noqa: PLR0913 - an audit row is a handful of facts
        self,
        action: str,
        actor: tuple[str, str],
        outcome: str = "success",
        *,
        target: tuple[str, str] | None = None,
        client_id: str | None = None,
        session_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        await self._repo.lock_chain()
        prev = await self._repo.last_hash() or GENESIS
        row = models.AuditLog(
            ts=datetime.now(UTC),
            actor_type=actor[0],
            actor_id=actor[1][:128],
            action=action,
            target_type=target[0] if target else None,
            target_id=target[1][:128] if target else None,
            client_id=client_id,
            session_id=session_id,
            ip=self._ip,
            user_agent=self._ua,
            outcome=outcome,
            details=_clean(details),
            prev_hash=prev,
            hash="",
        )
        row.hash = _digest(prev, row)
        await self._repo.add(row)

    async def verify(self) -> ChainStatus:
        prev, count = GENESIS, 0
        async for row in self._repo.iter_chain():
            count += 1
            if row.prev_hash != prev or row.hash != _digest(prev, row):
                return ChainStatus(False, count, row.seq)
            prev = row.hash
        return ChainStatus(True, count, None)

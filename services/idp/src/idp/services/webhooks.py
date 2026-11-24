"""Signed webhook events with retries (spec §30 E5).

Events are written to `webhook_deliveries` in the same transaction as the change that caused
them, so none is lost or invented; a background loop delivers them. Every POST carries
`X-IdP-Signature: t=<unix>,v1=<hex HMAC-SHA256 of "<t>.<body>">`: receivers reject old
timestamps and bad signatures. Payloads carry ids only, never emails or secrets.
"""

import asyncio
import hashlib
import hmac
import json
import secrets
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from idp.infra.backchannel import IPNetwork, _pin_public_address
from idp.infra.crypto.keystore import seal, unseal
from idp.infra.db import models
from idp.infra.db.repositories import aware

log = structlog.get_logger()
EVENTS = frozenset(
    {"user.created", "user.deleted", "session.revoked", "client.deleted", "key.rotated"}
)
MAX_ATTEMPTS = 6
BACKOFF = (10, 60, 300, 1800, 7200)  # seconds before attempts 2..6
POST_TIMEOUT = 5.0
BATCH = 20
SECRET_BYTES = 32


def sign(secret: bytes, timestamp: int, body: bytes) -> str:
    mac = hmac.new(secret, f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={mac}"


def verify_signature(secret: bytes, header: str, body: bytes, tolerance: int = 300) -> bool:
    """For receivers (and our own checks): constant-time compare and a freshness window."""
    try:
        parts = dict(item.split("=", 1) for item in header.split(","))
        timestamp = int(parts["t"])
    except (ValueError, KeyError):
        return False
    return abs(time.time() - timestamp) <= tolerance and hmac.compare_digest(
        sign(secret, timestamp, body), header
    )


class WebhookService:
    def __init__(self, db: AsyncSession, master_key: bytes) -> None:
        self._db, self._master_key = db, master_key

    async def register(self, url: str, events: list[str], actor: str) -> tuple[uuid.UUID, str]:
        if not set(events) <= EVENTS or not events:
            raise ValueError(f"events must be a non-empty subset of {sorted(EVENTS)}")
        secret = secrets.token_urlsafe(SECRET_BYTES)
        endpoint = models.WebhookEndpoint(
            url=url, events=sorted(set(events)), created_by=actor,
            secret_enc=b"",
        )  # fmt: skip
        self._db.add(endpoint)
        await self._db.flush()
        endpoint.secret_enc = seal(self._master_key, secret.encode(), str(endpoint.id).encode())
        return endpoint.id, secret  # the secret is shown once

    async def emit(self, event: str, data: dict[str, Any]) -> None:
        """Queue the event for every active endpoint that wants it."""
        stmt = select(models.WebhookEndpoint).where(models.WebhookEndpoint.active.is_(True))
        for endpoint in (await self._db.execute(stmt)).scalars():
            if event in endpoint.events:
                self._db.add(
                    models.WebhookDelivery(
                        endpoint_id=endpoint.id,
                        event=event,
                        payload={"event": event, "id": secrets.token_urlsafe(12),
                                 "created": int(time.time()), "data": data},
                    )
                )  # fmt: skip

    async def list_endpoints(self) -> list[models.WebhookEndpoint]:
        stmt = select(models.WebhookEndpoint).order_by(models.WebhookEndpoint.created_at)
        return list((await self._db.execute(stmt)).scalars())

    async def delete(self, endpoint_id: uuid.UUID) -> bool:
        row = await self._db.get(models.WebhookEndpoint, endpoint_id)
        if row is None:
            return False
        row.active = False
        return True


async def deliver_due(
    sessionmaker: async_sessionmaker[AsyncSession],
    master_key: bytes,
    now: datetime | None = None,
    allowed_networks: tuple[IPNetwork, ...] = (),
) -> int:
    """Send what is due. Returns how many deliveries were attempted."""
    now = now or datetime.now(UTC)
    async with sessionmaker() as db, db.begin():
        stmt = (
            select(models.WebhookDelivery)
            .where(
                models.WebhookDelivery.status == "pending",
                models.WebhookDelivery.next_attempt_at <= now,
            )
            .order_by(models.WebhookDelivery.next_attempt_at)
            .limit(BATCH)
        )
        due = list((await db.execute(stmt)).scalars())
        for delivery in due:
            endpoint = await db.get(models.WebhookEndpoint, delivery.endpoint_id)
            if endpoint is None or not endpoint.active:
                delivery.status = "failed"
                continue
            status = await _post(endpoint, delivery, master_key, allowed_networks)
            delivery.attempts += 1
            delivery.last_status = status
            if status is not None and 200 <= status < 300:  # noqa: PLR2004
                delivery.status = "delivered"
            elif delivery.attempts >= MAX_ATTEMPTS:
                delivery.status = "failed"
                log.warning("webhook.gave_up", endpoint=str(endpoint.id), event=delivery.event)
            else:
                wait = BACKOFF[min(delivery.attempts - 1, len(BACKOFF) - 1)]
                delivery.next_attempt_at = now + timedelta(seconds=wait)
    return len(due)


async def _post(
    endpoint: models.WebhookEndpoint,
    delivery: models.WebhookDelivery,
    key: bytes,
    allowed_networks: tuple[IPNetwork, ...] = (),
) -> int | None:
    target = await _pin_public_address(endpoint.url, allowed_networks)
    if target is None:
        return None  # an internal address is never delivered to (SSRF)
    pinned_url, host_header, sni = target
    secret = unseal(key, endpoint.secret_enc, str(endpoint.id).encode())
    body = json.dumps(delivery.payload, separators=(",", ":")).encode()
    headers = {
        "Host": host_header,
        "Content-Type": "application/json",
        "X-IdP-Signature": sign(secret, int(time.time()), body),
        "X-IdP-Event": delivery.event,
    }
    try:
        async with httpx.AsyncClient(timeout=POST_TIMEOUT, follow_redirects=False) as http:
            response = await http.post(pinned_url, content=body, headers=headers,
                                       extensions={"sni_hostname": sni} if sni else {})  # fmt: skip
    except httpx.HTTPError:
        return None
    return response.status_code


async def run_webhook_loop(
    sessionmaker: async_sessionmaker[AsyncSession],
    master_key: bytes,
    interval: int,
    allowed_networks: tuple[IPNetwork, ...] = (),
) -> None:
    while True:
        await asyncio.sleep(interval)
        try:
            await deliver_due(sessionmaker, master_key, allowed_networks=allowed_networks)
        except Exception:  # keep the loop alive; the next tick retries
            log.exception("webhook.loop_failed")


__all__ = ["aware", "deliver_due", "run_webhook_loop", "sign", "verify_signature", "WebhookService"]

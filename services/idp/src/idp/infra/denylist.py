"""Revocation denylist (spec §7.2): `deny:sid:{sid}` and `deny:jti:{jti}`, expiring on their own."""

import time
from typing import Protocol

from redis.asyncio import Redis


class Denylist(Protocol):
    async def deny(self, key: str, ttl_seconds: int) -> None: ...
    async def is_denied(self, key: str) -> bool: ...


def sid_key(sid: str) -> str:
    return f"deny:sid:{sid}"


def client_key(client_id: str) -> str:
    return f"deny:client:{client_id}"  # a deleted or suspended app: its tokens die at once


def jti_key(jti: str) -> str:
    return f"deny:jti:{jti}"


class InMemoryDenylist:
    # ponytail: single-process (lite mode); Redis whenever IDP_REDIS_URL is set.
    def __init__(self) -> None:
        self._expiry: dict[str, float] = {}

    async def deny(self, key: str, ttl_seconds: int) -> None:
        self._expiry[key] = time.monotonic() + max(ttl_seconds, 1)

    async def is_denied(self, key: str) -> bool:
        return self._expiry.get(key, 0.0) > time.monotonic()


class RedisDenylist:
    def __init__(self, redis: Redis) -> None:
        self._redis = redis

    async def deny(self, key: str, ttl_seconds: int) -> None:
        await self._redis.set(key, "1", ex=max(ttl_seconds, 1))

    async def is_denied(self, key: str) -> bool:
        return bool(await self._redis.exists(key))

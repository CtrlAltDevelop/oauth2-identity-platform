"""jti replay protection: `claim` returns True only the first time a key is seen."""

import time
from typing import Protocol

from redis.asyncio import Redis


class JtiStore(Protocol):
    async def claim(self, key: str, ttl_seconds: int) -> bool: ...


class InMemoryJtiStore:
    # ponytail: single-process only (lite mode); Redis is used whenever IDP_REDIS_URL is set.
    def __init__(self) -> None:
        self._expiry: dict[str, float] = {}

    async def claim(self, key: str, ttl_seconds: int) -> bool:
        now = time.monotonic()
        self._expiry = {k: exp for k, exp in self._expiry.items() if exp > now}
        if key in self._expiry:
            return False
        self._expiry[key] = now + ttl_seconds
        return True


class RedisJtiStore:
    def __init__(self, redis: Redis) -> None:
        self._redis = redis

    async def claim(self, key: str, ttl_seconds: int) -> bool:
        return bool(await self._redis.set(f"jti:{key}", "1", nx=True, ex=max(ttl_seconds, 1)))

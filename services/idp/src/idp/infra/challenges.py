"""Short-lived single-use values (WebAuthn challenges): `webauthn:challenge:{ctx}` (spec §7.2)."""

import time
from typing import Protocol

from redis.asyncio import Redis


class ChallengeStore(Protocol):
    async def put(self, key: str, value: bytes, ttl_seconds: int) -> None: ...
    async def get(self, key: str) -> bytes | None: ...
    async def pop(self, key: str) -> bytes | None: ...


class InMemoryChallengeStore:
    # ponytail: single-process (lite mode); Redis whenever IDP_REDIS_URL is set.
    def __init__(self) -> None:
        self._items: dict[str, tuple[float, bytes]] = {}

    async def put(self, key: str, value: bytes, ttl_seconds: int) -> None:
        self._items[key] = (time.monotonic() + ttl_seconds, value)

    async def get(self, key: str) -> bytes | None:
        expiry, value = self._items.get(key, (0.0, b""))
        return value if expiry > time.monotonic() else None

    async def pop(self, key: str) -> bytes | None:
        expiry, value = self._items.pop(key, (0.0, b""))
        return value if expiry > time.monotonic() else None


class RedisChallengeStore:
    def __init__(self, redis: Redis) -> None:
        self._redis = redis

    async def put(self, key: str, value: bytes, ttl_seconds: int) -> None:
        await self._redis.set(key, value, ex=ttl_seconds)

    async def get(self, key: str) -> bytes | None:
        value = await self._redis.get(key)
        if value is None:
            return None
        return value if isinstance(value, bytes) else str(value).encode()

    async def pop(self, key: str) -> bytes | None:
        value = await self._redis.getdel(key)
        if value is None:
            return None
        return value if isinstance(value, bytes) else str(value).encode()

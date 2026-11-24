"""Fixed-window rate limiter. `allow` returns False once `limit` hits occurred in the window."""

import time
from typing import Protocol

from redis.asyncio import Redis


class RateLimiter(Protocol):
    async def allow(self, key: str, limit: int, window_seconds: int) -> bool: ...


class InMemoryRateLimiter:
    # ponytail: single-process (lite mode); fixed window can burst 2x at a boundary.
    def __init__(self) -> None:
        self._windows: dict[str, tuple[float, int]] = {}

    async def allow(self, key: str, limit: int, window_seconds: int) -> bool:
        now = time.monotonic()
        started, count = self._windows.get(key, (now, 0))
        if now - started >= window_seconds:
            started, count = now, 0
        self._windows[key] = (started, count + 1)
        if len(self._windows) > 10_000:
            self._windows = {k: v for k, v in self._windows.items() if now - v[0] < window_seconds}
        return count + 1 <= limit


class RedisRateLimiter:
    def __init__(self, redis: Redis) -> None:
        self._redis = redis

    async def allow(self, key: str, limit: int, window_seconds: int) -> bool:
        redis_key = f"rl:{key}"
        await self._redis.set(redis_key, 0, ex=window_seconds, nx=True)
        return int(await self._redis.incr(redis_key)) <= limit

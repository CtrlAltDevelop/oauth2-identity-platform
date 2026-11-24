"""JWKS cache: TTL refresh, refresh on unknown kid (rate limited), bounded stale-if-error."""

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from typing import Any, cast

from joserfc.jwk import KeySet, KeySetSerialization

log = logging.getLogger(__name__)
Fetcher = Callable[[], Awaitable[dict[str, Any]]]

DEFAULT_TTL = 600  # matches the IdP's Cache-Control max-age (spec §8.5)
MIN_REFRESH_INTERVAL = 10  # seconds between fetch attempts (also the failure back-off)
MAX_STALE = 3600  # past this, stop trusting cached keys: a revoked key must not live forever


class JwksCache:
    def __init__(  # noqa: PLR0913 - tunables are explicit keyword arguments
        self,
        fetch: Fetcher,
        ttl: float = DEFAULT_TTL,
        min_refresh_interval: float = MIN_REFRESH_INTERVAL,
        max_stale: float = MAX_STALE,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._fetch = fetch
        self._ttl = ttl
        self._min_interval = min_refresh_interval
        self._max_stale = max_stale
        self._clock = clock
        self._keyset: KeySet | None = None
        self._fetched_at = 0.0  # last successful fetch
        self._attempted_at: float | None = None  # last attempt, successful or not
        self._lock = asyncio.Lock()

    async def key_set_for(self, kid: str) -> KeySet:
        """Return a key set that should contain `kid`; fail closed if the keys are too old."""
        if self._needs_refresh(kid):
            async with self._lock:
                if self._needs_refresh(kid):  # another waiter may have refreshed already
                    await self._refresh()
        keyset = self._keyset
        if keyset is None or self._clock() - self._fetched_at >= self._max_stale:
            raise LookupError("no fresh JWKS available")
        return keyset

    def _needs_refresh(self, kid: str) -> bool:
        now = self._clock()
        if self._attempted_at is not None and now - self._attempted_at < self._min_interval:
            return False
        keyset = self._keyset
        return keyset is None or now - self._fetched_at >= self._ttl or not _has_kid(keyset, kid)

    async def _refresh(self) -> None:
        self._attempted_at = self._clock()
        try:
            keyset = KeySet.import_key_set(cast(KeySetSerialization, await self._fetch()))
        except Exception:
            log.warning("jwks fetch failed", exc_info=True)
            return
        self._keyset, self._fetched_at = keyset, self._clock()


def _has_kid(keyset: KeySet, kid: str) -> bool:
    return any(key.kid == kid for key in keyset.keys)

import contextlib
from typing import Any

from resource_guard.jwks import JwksCache
from resource_guard.testing import FakeIssuer


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


async def test_keys_are_cached_within_the_ttl(issuer: FakeIssuer) -> None:
    clock = Clock()
    cache = JwksCache(issuer.fetch, ttl=600, clock=clock)

    await cache.key_set_for(issuer.kid)
    clock.now += 599
    await cache.key_set_for(issuer.kid)

    assert issuer.fetch_count == 1


async def test_cache_refreshes_after_the_ttl(issuer: FakeIssuer) -> None:
    clock = Clock()
    cache = JwksCache(issuer.fetch, ttl=600, clock=clock)

    await cache.key_set_for(issuer.kid)
    clock.now += 601
    await cache.key_set_for(issuer.kid)

    assert issuer.fetch_count == 2


async def test_unknown_kid_refreshes_but_is_rate_limited(issuer: FakeIssuer) -> None:
    clock = Clock()
    cache = JwksCache(issuer.fetch, ttl=600, min_refresh_interval=10, clock=clock)
    await cache.key_set_for(issuer.kid)

    await cache.key_set_for("rotated-key")  # too soon: no refetch
    assert issuer.fetch_count == 1
    clock.now += 11
    await cache.key_set_for("rotated-key")  # allowed: refetch
    assert issuer.fetch_count == 2


async def test_stale_keys_are_served_when_the_idp_is_unreachable(issuer: FakeIssuer) -> None:
    clock = Clock()
    failing = False

    async def fetch() -> dict[str, Any]:
        if failing:
            raise OSError("down")
        return await issuer.fetch()

    cache = JwksCache(fetch, ttl=600, clock=clock)
    await cache.key_set_for(issuer.kid)
    failing = True
    clock.now += 601

    keyset = await cache.key_set_for(issuer.kid)

    assert [k.kid for k in keyset.keys] == [issuer.kid]


async def test_concurrent_unknown_kids_trigger_a_single_fetch(issuer: FakeIssuer) -> None:
    import asyncio

    clock = Clock()
    cache = JwksCache(issuer.fetch, ttl=600, min_refresh_interval=10, clock=clock)
    await cache.key_set_for(issuer.kid)
    clock.now += 11

    await asyncio.gather(*(cache.key_set_for(f"forged-{i}") for i in range(50)))

    assert issuer.fetch_count == 2  # initial fetch + exactly one refresh


async def test_keys_older_than_max_stale_are_not_trusted_when_refresh_keeps_failing(
    issuer: FakeIssuer,
) -> None:
    import pytest

    clock = Clock()
    failing = False

    async def fetch() -> dict[str, Any]:
        if failing:
            raise OSError("down")
        return await issuer.fetch()

    cache = JwksCache(fetch, ttl=600, max_stale=3600, clock=clock)
    await cache.key_set_for(issuer.kid)
    failing = True
    clock.now += 3000
    await cache.key_set_for(issuer.kid)  # stale but within bound: still served
    clock.now += 700

    with pytest.raises(LookupError):
        await cache.key_set_for(issuer.kid)


async def test_failed_refresh_backs_off_instead_of_hammering_the_idp(issuer: FakeIssuer) -> None:
    clock = Clock()
    calls = 0

    async def fetch() -> dict[str, Any]:
        nonlocal calls
        calls += 1
        raise OSError("down")

    cache = JwksCache(fetch, min_refresh_interval=10, clock=clock)
    for _ in range(5):
        with contextlib.suppress(LookupError):
            await cache.key_set_for("k")

    assert calls == 1

"""
RedisStatusCache (stls_id_status_cache.py, issue #84) against a REAL
Redis instance — no mocks. Covers what InMemoryStatusCache can't: TTL
actually enforced by Redis itself, and the JSON round-trip of
(fetch_time, is_revoked).

Requires a Redis instance reachable at STATUS_CACHE_TEST_REDIS_URL
(default redis://localhost:6379/15 — db 15, same isolated db
test_status_list_redis.py already uses for this package's other
Redis-backed tests). Flushes only that db, before and after — same
guard against a misconfigured URL silently pointing at the production
db (db 0) that test_status_list_redis.py already has, see its own
docstring for the incident that guard exists because of.
"""

import datetime as dt
import os
from urllib.parse import urlparse

import pytest
import redis.asyncio as redis

from stls_identity import RedisStatusCache

REDIS_URL = os.getenv("STATUS_CACHE_TEST_REDIS_URL", "redis://localhost:6379/15")

_db_path = urlparse(REDIS_URL).path.lstrip("/")
if _db_path in ("", "0"):
    raise RuntimeError(
        f"STATUS_CACHE_TEST_REDIS_URL={REDIS_URL!r} resolves to Redis DB "
        f"{_db_path or '0'} (the default production DB) — refusing to run "
        "tests that flushdb() against it. Use an isolated DB index, e.g. "
        "redis://localhost:6379/15."
    )


@pytest.fixture
async def redis_client():
    client = redis.Redis.from_url(REDIS_URL)
    await client.flushdb()
    yield client
    await client.flushdb()
    await client.aclose()


@pytest.fixture
async def cache(redis_client):
    c = RedisStatusCache(redis_url=REDIS_URL, namespace="stls:test:statuscache")
    yield c
    await c._r.aclose()


async def test_get_missing_key_returns_none(cache):
    assert await cache.get("absent") is None


async def test_put_then_get_round_trips(cache):
    fetch_time = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    await cache.put("k1", fetch_time, True, ttl_seconds=60)

    got = await cache.get("k1")
    assert got == (fetch_time, True)


async def test_zero_ttl_is_a_noop(cache):
    await cache.put("k2", dt.datetime.now(dt.timezone.utc), False, ttl_seconds=0)
    assert await cache.get("k2") is None


async def test_evict_removes_entry(cache):
    await cache.put("k3", dt.datetime.now(dt.timezone.utc), False, ttl_seconds=60)
    assert await cache.get("k3") is not None

    await cache.evict("k3")
    assert await cache.get("k3") is None

    await cache.evict("never-existed")  # no-op, must not raise


async def test_ttl_actually_expires(cache, redis_client):
    await cache.put("k4", dt.datetime.now(dt.timezone.utc), False, ttl_seconds=60)
    ttl = await redis_client.ttl(f"stls:test:statuscache:k4")
    assert 0 < ttl <= 60


async def test_namespace_isolates_from_other_keys(redis_client):
    a = RedisStatusCache(redis_url=REDIS_URL, namespace="stls:test:statuscache:a")
    b = RedisStatusCache(redis_url=REDIS_URL, namespace="stls:test:statuscache:b")
    try:
        now = dt.datetime.now(dt.timezone.utc)
        await a.put("same-key", now, True, ttl_seconds=60)

        assert await a.get("same-key") == (now, True)
        assert await b.get("same-key") is None
    finally:
        await a._r.aclose()
        await b._r.aclose()

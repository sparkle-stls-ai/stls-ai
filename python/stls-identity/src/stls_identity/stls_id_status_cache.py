"""
stls_identity.status_cache
============================

Issue #84: `fetch_remote_credential_status()` (stls_id_status.py) does a
live HTTP fetch on every single call — no cache, no TTL. A single
delegation-pair presentation already triggers 3 resolver calls per
incoming request (RequestPresentationVerifier.verify_request()). This
module adds an opt-in caching layer in front of ANY StatusResolver,
following the same `*_CACHE_BACKEND` convention already used elsewhere
in this package (IdentityCredentialCacheFactory, OperationalCredentialCacheFactory)
and in stls-core (SessionCacheFactory).

Contents:
  - StatusCacheBase    : ABC for the (fetch_time, is_revoked) cache
  - InMemoryStatusCache: in-process, TTL-only (default)
  - RedisStatusCache   : Redis-backed, shared across replicas
  - StatusCacheFactory : selects the backend from STATUS_CACHE_BACKEND
  - status_cache_key() : the (status_list_url, index) -> cache key used
                          by BOTH CachedStatusResolver below AND by
                          IdentityManager.revoke()/DelegationManager.revoke()
                          (stls_id_issuer.py/stls_id_delegation.py) for
                          active eviction — the same pair that already
                          identifies one credential's status-list entry
                          (CredentialStatus.status_list_credential +
                          .status_list_index).
  - CachedStatusResolver: wraps any StatusResolver with the cache above.

TTL vs MRI_SECONDS (fail-closed ceiling, stls_id_verifier.py): a cached
entry must never be allowed to outlive MRI_SECONDS=300, or caching would
silently widen the already-accepted staleness window instead of just
avoiding a redundant fetch within it. Enforced by clamping the TTL,
never by raising — a misconfigured deployment should still work, just
not get the exact TTL it configured.

Active eviction on revoke (decided 2026-12-13, closing issue #84's
open design decision #2): IdentityManager.revoke()/DelegationManager.revoke()
accept an optional `status_cache` and evict the matching entry
immediately after flipping the bit, rather than waiting out the TTL.
Honest limit: this only helps a verifier that shares the SAME cache
instance/backend as the revoking issuer (same process with the memory
backend — see the singleton note on StatusCacheFactory below — or a
shared Redis with the redis backend). It does NOT shorten the separate,
pre-existing latency floor of samples/server/sofia-admin's identity
bridge, which only republishes the externally-served, signed
StatusListCredential every STATUS_LIST_REFRESH_INTERVAL_SECONDS (default
60s, see run_identity_bridge.py) — a verifier fetching over HTTP through
that bridge still can't see a flipped bit before the bridge's own next
republish, eviction or not. Eviction removes the CACHE-induced tail on
top of that floor, not the floor itself.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import os
import time
from abc import ABC, abstractmethod

import redis.asyncio as redis

from .stls_id_status import MRI_SECONDS

logger = logging.getLogger(__name__)

DEFAULT_STATUS_CACHE_TTL_SECONDS = 60


def status_cache_key(status_list_url: str, index: int) -> str:
    """Shared by CachedStatusResolver (keyed off the credential being
    verified) and IdentityManager.revoke()/DelegationManager.revoke()
    (keyed off the credential being revoked) — same pair, same key, so
    an eviction always lands on exactly the entry a later lookup would
    have produced."""
    return f"{status_list_url}#{index}"


def _clamp_ttl(ttl_seconds: int) -> int:
    """Never let a configured/explicit TTL reach or exceed MRI_SECONDS
    — see module docstring. Clamps rather than raises: a misconfigured
    deployment still works correctly, just with less caching benefit
    than it asked for."""
    if ttl_seconds >= MRI_SECONDS:
        logger.warning(
            "status cache TTL %ds >= MRI_SECONDS (%ds) — clamping to %ds to "
            "avoid widening the existing revocation-freshness guarantee.",
            ttl_seconds, MRI_SECONDS, MRI_SECONDS - 1,
        )
        return MRI_SECONDS - 1
    if ttl_seconds <= 0:
        return 0
    return ttl_seconds


class StatusCacheBase(ABC):
    """Interface for caching one (status_list_url, index) entry's
    already-fetched (fetch_time, is_revoked) result."""

    @abstractmethod
    async def get(self, key: str) -> tuple[dt.datetime, bool] | None:
        """Returns the cached (fetch_time, is_revoked), or None if
        absent/expired."""

    @abstractmethod
    async def put(self, key: str, fetch_time: dt.datetime, is_revoked: bool, ttl_seconds: int) -> None:
        """Caches the result for ttl_seconds. A ttl_seconds <= 0 is a
        no-op — nothing safe to cache with no lifetime."""

    @abstractmethod
    async def evict(self, key: str) -> None:
        """Removes whatever is cached for key, if anything — called by
        IdentityManager.revoke()/DelegationManager.revoke() right after
        flipping the status-list bit, so a later verification doesn't
        keep reading a pre-revocation cache hit for up to TTL seconds.
        A no-op if nothing was cached."""


class InMemoryStatusCache(StatusCacheBase):
    """Dev/single-instance default. Does not survive a process restart
    nor a multi-replica scale-out — same caveat as every other
    InMemory* store in this package. Uses time.monotonic(), immune to
    wall-clock adjustments (same choice as InMemorySessionCache in
    stls-core)."""

    def __init__(self) -> None:
        self._store: dict[str, tuple[dt.datetime, bool, float]] = {}

    async def get(self, key: str) -> tuple[dt.datetime, bool] | None:
        entry = self._store.get(key)
        if entry is None:
            return None
        fetch_time, is_revoked, expires_at = entry
        if time.monotonic() > expires_at:
            del self._store[key]
            return None
        return fetch_time, is_revoked

    async def put(self, key: str, fetch_time: dt.datetime, is_revoked: bool, ttl_seconds: int) -> None:
        if ttl_seconds <= 0:
            return
        self._store[key] = (fetch_time, is_revoked, time.monotonic() + ttl_seconds)

    async def evict(self, key: str) -> None:
        self._store.pop(key, None)


class RedisStatusCache(StatusCacheBase):
    """Persistent, shared across replicas of the same deployment — same
    convention as RedisSessionCache (stls-core). Async client: this
    sits in the hot async verification path
    (RequestPresentationVerifier.verify_request()), unlike
    RedisIdentityCredentialCache's sync client, which only runs at
    startup/tool-call time."""

    def __init__(
        self,
        redis_url: str = "redis://localhost:6379",
        namespace: str = "stls:identity:statuscache",
    ) -> None:
        self._r = redis.Redis.from_url(redis_url, decode_responses=True)
        self._ns = namespace

    def _key(self, key: str) -> str:
        return f"{self._ns}:{key}"

    async def get(self, key: str) -> tuple[dt.datetime, bool] | None:
        raw = await self._r.get(self._key(key))
        if raw is None:
            return None
        data = json.loads(raw)
        return dt.datetime.fromisoformat(data["fetch_time"]), bool(data["is_revoked"])

    async def put(self, key: str, fetch_time: dt.datetime, is_revoked: bool, ttl_seconds: int) -> None:
        if ttl_seconds <= 0:
            return
        payload = json.dumps({"fetch_time": fetch_time.isoformat(), "is_revoked": is_revoked})
        await self._r.set(self._key(key), payload, ex=ttl_seconds)

    async def evict(self, key: str) -> None:
        await self._r.delete(self._key(key))


class StatusCacheFactory:
    """Mirrors IdentityCredentialCacheFactory.build() — INCLUDING its
    memory-backend singleton (same issue #90 reasoning): active
    eviction-on-revoke (see module docstring) only works in-process if
    IdentityManager.revoke() and the CachedStatusResolver it's evicting
    from share the SAME InMemoryStatusCache instance. Without this
    singleton, every fresh .build() call under the memory backend would
    hand back an empty store, silently breaking eviction for exactly
    the same reason that issue called out for the credential caches.
    The redis backend already behaves this way for free (every
    .build() call reaches the same external Redis).
    """

    _memory_singleton: InMemoryStatusCache | None = None

    @staticmethod
    def build() -> StatusCacheBase:
        backend = os.getenv("STATUS_CACHE_BACKEND", "memory").strip().lower()

        if backend == "redis":
            url = (
                os.getenv("STATUS_CACHE_REDIS_URL")
                # STATUS_LIST_REDIS_URL fallback: existing deployments
                # already point every identity-adjacent cache at the
                # same Redis as the status list itself (see
                # IdentityCredentialCacheFactory's identical fallback) —
                # no second URL needed just to repeat the same value.
                or os.getenv("STATUS_LIST_REDIS_URL")
                or "redis://localhost:6379"
            )
            ns = os.getenv("STATUS_CACHE_REDIS_NAMESPACE", "stls:identity:statuscache")
            return RedisStatusCache(redis_url=url, namespace=ns)

        if backend == "memory":
            if StatusCacheFactory._memory_singleton is None:
                StatusCacheFactory._memory_singleton = InMemoryStatusCache()
            return StatusCacheFactory._memory_singleton

        raise ValueError(
            f"STATUS_CACHE_BACKEND='{backend}' not recognized. "
            "Supported values: 'memory' (default), 'redis'."
        )

    @staticmethod
    def reset_memory_singleton() -> None:
        """Test-only: drops the shared in-memory store so unrelated
        test cases don't leak cached revocation state into one another
        — see IdentityCredentialCacheFactory.reset_memory_singleton()."""
        StatusCacheFactory._memory_singleton = None


class CachedStatusResolver:
    """Wraps any StatusResolver (stls_id_request_verifier.py) with the
    cache above — itself matches the StatusResolver shape
    (`async def __call__(credential) -> (fetch_time, is_revoked)`), so
    it can be passed anywhere a plain resolver is expected, including
    RequestPresentationVerifier's constructor.

    Caches per (status_list_url, index), not per-credential-id: every
    credential whose issuer published that entry shares one cache
    slot, same granularity revocation itself operates at.
    """

    def __init__(
        self,
        resolver,
        *,
        cache: StatusCacheBase | None = None,
        ttl_seconds: int | None = None,
    ) -> None:
        self._resolver = resolver
        self._cache = cache if cache is not None else StatusCacheFactory.build()
        configured_ttl = (
            ttl_seconds if ttl_seconds is not None
            else int(os.getenv("STATUS_CACHE_TTL", str(DEFAULT_STATUS_CACHE_TTL_SECONDS)))
        )
        self._ttl = _clamp_ttl(configured_ttl)

    async def __call__(self, credential) -> tuple[dt.datetime, bool]:
        key = status_cache_key(
            credential.credential_status.status_list_credential,
            credential.credential_status.status_list_index,
        )
        cached = await self._cache.get(key)
        if cached is not None:
            return cached

        result = await self._resolver(credential)
        await self._cache.put(key, result[0], result[1], self._ttl)
        return result

    async def evict(self, status_list_url: str, index: int) -> None:
        """Convenience wrapper around the underlying cache's evict(),
        for a caller that only has the (url, index) pair, not a full
        credential object (e.g. IdentityManager.revoke())."""
        await self._cache.evict(status_cache_key(status_list_url, index))

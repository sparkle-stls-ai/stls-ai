"""
stls_core_identity_challenge_cache.py
--------------------------------------
PendingChallengeCache — bounded, atomic-pop pending-challenge store shared
by stls-mcp's _AuthGateASGI and stls-a2a's SecureA2AHTTPMiddleware
(issue #103). Factored out of both (previously a plain
Dict[str, Tuple[str, float]] duplicated in each package) to fix two
related gaps in one place:

Contents (issue #105 added the second and third of these; the module
used to expose only the concrete in-memory class as PendingChallengeCache):
  - PendingChallengeCacheBase      : ABC for the pending-challenge store
  - InMemoryPendingChallengeCache  : in-process LRU (default)
  - RedisPendingChallengeCache     : Redis-backed, for multi-replica servers
  - PendingChallengeCacheFactory   : selects the backend from
                                      IDENTITY_CHALLENGE_CACHE_BACKEND
  - PendingChallengeCache          : alias of InMemoryPendingChallengeCache
                                      (backward compat)

Environment variables (Redis backend only; the in-memory backend's own
knobs are unchanged, see InMemoryPendingChallengeCache below):
  IDENTITY_CHALLENGE_CACHE_BACKEND          memory (default) | redis
  IDENTITY_CHALLENGE_CACHE_REDIS_URL        redis://localhost:6379
  IDENTITY_CHALLENGE_CACHE_REDIS_NAMESPACE  stls:pc  (Redis key prefix,
                                             distinct from stls:sc/stls:ks)
  STLS_IDENTITY_CHALLENGE_TTL_SECONDS       fallback TTL (default 120) used
                                             only when PendingChallengeCacheFactory.build()
                                             is called without an explicit
                                             ttl_seconds — real callers
                                             (stls_mcp_auth.py,
                                             stls_a2a_integration.py) pass
                                             their own _IDENTITY_CHALLENGE_TTL_SECONDS
                                             constant explicitly instead, so
                                             this is a single source of
                                             truth only for standalone use.

1. TOCTOU race on challenge consumption: a plain dict read (get) followed
   much later by a conditional pop (only on verification success) lets
   two concurrent requests for the same session_id both read the still-
   cached challenge before either removes it, so both can independently
   pass verification against the same signed presentation. pop() here IS
   the read — there is no separate get() a caller could misuse to
   reintroduce the race, by construction.

2. Unbounded growth: a session that triggers a challenge and never
   completes it used to live in the dict forever (only ever removed on
   success). issue() AND restore_if_absent() now evict the oldest
   pending challenge, LRU-style, before ever growing past
   STLS_IDENTITY_CHALLENGE_CACHE_MAX entries — same bounding strategy
   InMemorySessionCache already uses for sessions
   (stls_core_session.py). Both insertion paths share one
   _make_room() so the bound holds no matter which one grows the
   cache — an earlier version only enforced it in issue(), letting
   restore_if_absent() push the cache past the configured max (found
   via external review, confirmed by code inspection: N pending
   verifications in flight + N fresh challenges issued for other
   sessions while they're pending + all N in-flight verifications then
   erroring out could grow the cache to 2N).

max_size (explicit or via STLS_IDENTITY_CHALLENGE_CACHE_MAX) must be a
positive integer — rejected otherwise at construction, rather than
silently misbehaving later (an earlier version let 0 reach
_store.popitem() on an empty store, raising KeyError on the very first
issue() call).

Multi-replica sharing (issue #105): RedisPendingChallengeCache below
closes the gap this module's previous version left open — if the
server runs multiple replicas behind a load balancer without sticky
sessions, a challenge minted by replica A used to be invisible to
replica B handling the client's retry (the in-memory dict never left
the process that minted it). RedisPendingChallengeCache moves the same
issue()/pop()/restore_if_absent() contract onto a shared Redis key per
session_id, so any replica can see a challenge minted by another.

minted_at convention: InMemoryPendingChallengeCache treats minted_at as
an opaque float, compared only against values it itself handed back —
any consistent clock works (callers use time.monotonic(), fine within
one process). RedisPendingChallengeCache's restore_if_absent() needs to
compute how much of the original TTL window is left, which only makes
sense against a wall clock shared across processes — so any caller that
might run against the Redis backend (i.e. everyone going through
PendingChallengeCacheFactory) MUST pass time.time(), not
time.monotonic(). Both real callers (stls_mcp_auth.py,
stls_a2a_integration.py) were updated to time.time() as part of #105;
InMemoryPendingChallengeCache's own correctness doesn't depend on which
wall/monotonic clock is used, so this is a safe, behavior-preserving
change there.

Async interface (found via external review of the first #105 cut):
issue()/pop()/restore_if_absent() are all `async def`, on BOTH
backends. RedisPendingChallengeCache genuinely needs this — it uses
redis.asyncio, not the synchronous redis-py client, because its
original synchronous version was blocking the whole event loop (and
every other request that loop was serving) for the duration of each
Redis round trip, called unawaited from stls-mcp's/stls-a2a's async
request-handling code. InMemoryPendingChallengeCache does no real I/O
at all, so making it `async def` too is purely for interface
uniformity with RedisPendingChallengeCache (same reasoning as
SessionCacheBase's own Node port, see node/stls-core/src/session.ts's
docstring) — there is no `await`-tolerant syntax in Python for a
caller that doesn't statically know which backend it has, unlike
JavaScript's `await` on a non-Promise value, so both backends must
genuinely be coroutines for one `await`-ing caller to work against
either. __len__ is deliberately NOT part of this interface (Python has
no async protocol for `len()`) — it stays a concrete, synchronous
convenience method on InMemoryPendingChallengeCache only, unused in
production code; RedisPendingChallengeCache has no equivalent.
RedisSessionCache (stls_core_session.py) has the identical synchronous-
redis-py blocking problem, not fixed here — tracked separately.
"""

from __future__ import annotations

import json
import logging
import math
import os
import time
from abc import ABC, abstractmethod
from collections import OrderedDict
from typing import Optional, Tuple

from .stls_core_atrest import AtRestCipher

logger = logging.getLogger(__name__)

__all__ = [
    "PendingChallengeCacheBase",
    "InMemoryPendingChallengeCache",
    "RedisPendingChallengeCache",
    "PendingChallengeCacheFactory",
    "PendingChallengeCache",
]


class PendingChallengeCacheBase(ABC):
    """
    Common interface for the pending identity-presentation challenge
    store. Implementations: InMemoryPendingChallengeCache,
    RedisPendingChallengeCache. Backend selected by
    PendingChallengeCacheFactory.build().

    Deliberately exposes only issue()/pop()/restore_if_absent() — no
    get() — so a future caller can't reintroduce the read-then-pop race
    this was built to close (issue #103).

    All three are `async def` on both backends (issue #105) — see the
    module docstring for why. __len__ is intentionally not part of
    this interface: Python has no async protocol for `len()`, and
    nothing in production code calls it polymorphically.
    """

    @abstractmethod
    async def issue(self, session_id: str, challenge: str, minted_at: float) -> None:
        """Mints/overwrites the pending challenge for session_id."""

    @abstractmethod
    async def pop(self, session_id: str) -> Optional[Tuple[str, float]]:
        """Atomically removes and returns the pending challenge for
        session_id, or None if there isn't one (including: there was
        one, but it's past its TTL)."""

    @abstractmethod
    async def restore_if_absent(self, session_id: str, entry: Tuple[str, float]) -> None:
        """Puts a popped entry back, but only if nothing has claimed
        session_id since."""


class InMemoryPendingChallengeCache(PendingChallengeCacheBase):
    """
    session_id -> (challenge, minted_at), LRU-bounded, single process.

    Does not survive a process restart nor a multi-replica scale-out —
    for multi-replica servers use RedisPendingChallengeCache instead
    (issue #105).
    """

    def __init__(self, max_size: Optional[int] = None) -> None:
        if max_size is None:
            raw = os.getenv("STLS_IDENTITY_CHALLENGE_CACHE_MAX", "4096")
            try:
                max_size = int(raw)
            except ValueError:
                raise ValueError(
                    "STLS_IDENTITY_CHALLENGE_CACHE_MAX must be a "
                    f"positive integer, got {raw!r}"
                ) from None
        # isinstance, not just <= 0: a caller bypassing the env path
        # (max_size passed directly) could still hand us a float,
        # including float("nan") — nan compares False to every <= 0
        # check, which would otherwise slip through and then also
        # compare False to _make_room()'s `>=`, silently disabling
        # the bound (found via external review of this same fix).
        if not isinstance(max_size, int) or max_size <= 0:
            raise ValueError(
                "PendingChallengeCache max_size must be a positive "
                f"integer, got {max_size!r}"
            )
        self._max_size: int = max_size
        self._store: "OrderedDict[str, Tuple[str, float]]" = OrderedDict()

    def _make_room(self) -> None:
        """Evicts the oldest pending entry(ies), LRU-style, until the
        cache is under capacity — shared by issue() and
        restore_if_absent() so the bound holds regardless of which one
        grows the cache."""
        while len(self._store) >= self._max_size:
            evicted_id, _ = self._store.popitem(last=False)
            logger.info(
                "PendingChallengeCache: evicted oldest pending challenge "
                "for session_id=%s (max=%d)", evicted_id, self._max_size,
            )

    async def issue(self, session_id: str, challenge: str, minted_at: float) -> None:
        """Mints/overwrites the pending challenge for session_id. Evicts
        the oldest pending entry first (LRU) if already at capacity.

        `async def` for interface parity with RedisPendingChallengeCache
        only — no real I/O happens here, the body is exactly what a
        synchronous version would be."""
        self._store.pop(session_id, None)
        self._make_room()
        self._store[session_id] = (challenge, minted_at)

    async def pop(self, session_id: str) -> Optional[Tuple[str, float]]:
        """Atomically removes and returns the pending challenge for
        session_id, or None if there isn't one. The read and the removal
        are the SAME dict.pop() call — nothing can observe the entry
        between "it's there" and "it's gone" (issue #103)."""
        return self._store.pop(session_id, None)

    async def restore_if_absent(self, session_id: str, entry: Tuple[str, float]) -> None:
        """Puts a popped entry back, but only if nothing has claimed
        session_id since. Used when verification itself errored (a
        service outage, not a client rejection) so a transient
        identity_verifier failure doesn't force an otherwise-innocent
        client to re-mint and re-sign a brand new challenge. Still
        bound-respecting: may evict a DIFFERENT, older entry to make
        room for this restore."""
        if session_id in self._store:
            return
        self._make_room()
        self._store[session_id] = entry

    def __len__(self) -> int:
        return len(self._store)


# ---------------------------------------------------------------------------
# RedisPendingChallengeCache — Redis backend for multi-replica servers
# ---------------------------------------------------------------------------

class RedisPendingChallengeCache(PendingChallengeCacheBase):
    """
    Pending identity-presentation challenges on Redis, for multi-replica
    server deployments (issue #105): a challenge minted by one replica
    must be visible to whichever replica handles the client's retry.

    Redis layout:
      {prefix}:{session_id}  ->  JSON {"challenge": "<str>", "minted_at": <float>}
                                  optionally AES-256-GCM-sealed as a whole
                                  when STLS_CORE_ATREST_KEY is set (see
                                  stls_core_atrest.py) — same opt-in
                                  posture as RedisSessionCache/
                                  RedisArqitKeyStore, domain-separated via
                                  HKDF so one KEK safely serves all three.
                                  TTL = ttl_seconds, set on issue() — a
                                  challenge nobody ever answers simply
                                  expires on its own, no separate eviction
                                  pass needed (unlike the in-memory
                                  backend's LRU bound).

    pop() uses GETDEL (Redis >=6.2): the read and the removal are one
    atomic server-side operation, so two concurrent requests for the same
    session_id — even landing on different replicas — can never both
    observe the same cached challenge (issue #103's guarantee, now also
    holding across replicas, not just within one process).

    restore_if_absent() uses SET NX so it never clobbers a challenge a
    concurrent request already issued for the same session_id (mirrors
    the in-memory backend's `if session_id in self._store: return`).
    Unlike the in-memory backend, it must also decide its own TTL: minted_at
    (expected to be time.time(), see module docstring) lets it compute how
    much of the original window is left and set exactly that as the
    restored key's TTL — not a fresh ttl_seconds, which would let a slow
    verifier outage silently extend a challenge's life every time it's hit.
    If the window has already elapsed, it does not restore at all (same
    outcome as the in-memory backend: the entry is gone, next pop() finds
    nothing, caller re-mints).

    Uses redis.asyncio (not the synchronous redis-py client): an earlier
    version of this class used the synchronous client, whose `set()`/
    `getdel()` calls are real blocking network I/O. Called un-awaited
    from stls-mcp's/stls-a2a's `async def _check_identity_async()`, each
    call blocked the WHOLE event loop — and every other request that
    process was concurrently serving — for the duration of the Redis
    round trip, not just the current request (found via external
    review). redis.asyncio genuinely yields control back to the event
    loop instead. No `__len__` here (unlike RedisSessionCache) — Python
    has no async protocol for `len()`, and nothing calls it on this
    class.
    """

    def __init__(
        self,
        redis_url: str = "redis://localhost:6379",
        prefix: str = "stls:pc",
        ttl_seconds: int = 120,
    ) -> None:
        try:
            from redis.asyncio import Redis
        except ImportError as exc:
            raise ImportError(
                "redis>=7.4.0 is required for IDENTITY_CHALLENGE_CACHE_BACKEND=redis. "
                "Install it with: pip install 'redis>=7.4.0'"
            ) from exc

        if not isinstance(ttl_seconds, int) or ttl_seconds <= 0:
            raise ValueError(
                f"RedisPendingChallengeCache ttl_seconds must be a positive "
                f"integer, got {ttl_seconds!r}"
            )

        # Construction itself is synchronous/non-blocking — redis.asyncio.Redis
        # connects lazily on the first real command, same as the synchronous
        # client did, so __init__ doesn't need to be (and isn't) async.
        self._r = Redis.from_url(redis_url, decode_responses=True)
        self._prefix = prefix
        self._ttl = ttl_seconds

        self._cipher = AtRestCipher.from_env(label=b"stls-core/identity-challenge-cache")
        if self._cipher is None:
            logger.warning(
                "RedisPendingChallengeCache: STLS_CORE_ATREST_KEY is not set — "
                "pending-challenge entries are stored in plaintext (see issue #20)."
            )

        logger.info(
            "RedisPendingChallengeCache initialized: prefix=%s url=%s ttl=%ds",
            prefix, redis_url, ttl_seconds,
        )

    def _key(self, session_id: str) -> str:
        return f"{self._prefix}:{session_id}"

    def _serialize(self, challenge: str, minted_at: float) -> str:
        payload = json.dumps({"challenge": challenge, "minted_at": minted_at}).encode("utf-8")
        if self._cipher is not None:
            import base64
            return base64.b64encode(self._cipher.seal(payload)).decode()
        return payload.decode("utf-8")

    def _deserialize(self, raw: str) -> Optional[Tuple[str, float]]:
        try:
            if self._cipher is not None:
                import base64
                payload = self._cipher.open(base64.b64decode(raw))
            else:
                payload = raw.encode("utf-8")
            data = json.loads(payload)
            return (data["challenge"], float(data["minted_at"]))
        except Exception as exc:
            logger.error("RedisPendingChallengeCache: deserialization error: %s", exc)
            return None

    async def issue(self, session_id: str, challenge: str, minted_at: float) -> None:
        value = self._serialize(challenge, minted_at)
        await self._r.set(self._key(session_id), value, ex=self._ttl)
        logger.debug("RedisPendingChallengeCache.issue: session_id=%s", session_id)

    async def pop(self, session_id: str) -> Optional[Tuple[str, float]]:
        raw = await self._r.getdel(self._key(session_id))
        if raw is None:
            return None
        return self._deserialize(raw)

    async def restore_if_absent(self, session_id: str, entry: Tuple[str, float]) -> None:
        challenge, minted_at = entry
        remaining = self._ttl - (time.time() - minted_at)
        if remaining <= 0:
            # The original window has already elapsed — same outcome as
            # just not restoring: the next pop() finds nothing either way.
            return
        value = self._serialize(challenge, minted_at)
        await self._r.set(self._key(session_id), value, nx=True, ex=math.ceil(remaining))


# ---------------------------------------------------------------------------
# PendingChallengeCacheFactory
# ---------------------------------------------------------------------------

class PendingChallengeCacheFactory:
    """
    Builds the PendingChallengeCache backend based on
    IDENTITY_CHALLENGE_CACHE_BACKEND. See the module docstring for the
    full list of environment variables.
    """

    @staticmethod
    def build(
        ttl_seconds: Optional[int] = None,
        max_size: Optional[int] = None,
    ) -> PendingChallengeCacheBase:
        """
        Args:
            ttl_seconds: Redis backend only — how long a minted challenge
                         stays valid. Callers should pass their own
                         freshness-check constant here explicitly (see
                         module docstring) rather than relying on the
                         env-var fallback, so the two never drift apart.
            max_size:    In-memory backend only — forwarded to
                         InMemoryPendingChallengeCache (defaults to
                         STLS_IDENTITY_CHALLENGE_CACHE_MAX as before).
        """
        backend = os.getenv("IDENTITY_CHALLENGE_CACHE_BACKEND", "memory").strip().lower()

        if backend == "redis":
            effective_ttl = (
                ttl_seconds if ttl_seconds is not None
                else int(os.getenv("STLS_IDENTITY_CHALLENGE_TTL_SECONDS", "120"))
            )
            url = os.getenv("IDENTITY_CHALLENGE_CACHE_REDIS_URL", "redis://localhost:6379")
            prefix = os.getenv("IDENTITY_CHALLENGE_CACHE_REDIS_NAMESPACE", "stls:pc")
            return RedisPendingChallengeCache(
                redis_url=url, prefix=prefix, ttl_seconds=effective_ttl,
            )

        if backend == "memory":
            return InMemoryPendingChallengeCache(max_size=max_size)

        raise ValueError(
            f"IDENTITY_CHALLENGE_CACHE_BACKEND='{backend}' not recognized. "
            "Supported values: 'memory' (default), 'redis'."
        )


# ---------------------------------------------------------------------------
# Backward compatibility
# ---------------------------------------------------------------------------

# PendingChallengeCache = InMemoryPendingChallengeCache to avoid breaking
# existing code that does `from stls_core import PendingChallengeCache` or
# `PendingChallengeCache()`.
PendingChallengeCache = InMemoryPendingChallengeCache

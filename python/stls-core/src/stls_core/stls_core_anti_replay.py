"""
stls_core_anti_replay.py
--------------------------
Anti-replay window for post-handshake STLS traffic (issue #100):
rejects an encrypted envelope whose IV has already been seen, within a
bounded time window, for the same session_id.

Design note — why the IV, not a new sequence-number field:
    The originally discussed design added a monotonically increasing
    sequence number per session+direction, bound into the AAD. That
    would need a NEW envelope field (a wire-format change) and, more
    seriously, a counter some single authority increments atomically —
    but a StlsTransport can be reconstituted from shared derived keys
    on more than one server replica (issue #20's whole point), and two
    replicas independently incrementing their own local counter could
    both assign the same seq to two distinct, legitimate messages,
    rejecting one as a false-positive replay.

    Every encrypt() call already generates a fresh, 96-bit random IV —
    required for AES-GCM's own security (reusing an IV under the same
    key is already catastrophic regardless of replay concerns), so it
    is already, in effect, a per-message nonce. Tracking "have I seen
    this (session_id, iv) pair before" needs no new field, no counter,
    and no cross-replica coordination for GENERATING values — only for
    checking them, which is exactly what the shared Redis backend below
    already does atomically in one round trip (SET NX EX). Collision
    between two independently-generated legitimate IVs is the same
    negligible probability AES-GCM's own security already depends on.

Deliberately NOT wired into StlsTransport.decrypt() itself:
    decrypt() is synchronous and protocol-agnostic; the Redis backend
    needs an async round trip (same redis.asyncio lesson as issue #105's
    PendingChallengeCache — see that module's docstring for the blocking-
    event-loop bug a synchronous Redis client caused there). Forcing
    decrypt() itself to become async would be a breaking change to every
    existing caller, for a check that's meaningful only to the specific
    callers that terminate a session (stls-mcp's/stls-a2a's request
    middleware) — they call check_and_mark() themselves, AFTER
    decrypt() has already confirmed the envelope is cryptographically
    authentic, exactly where PendingChallengeCache's own check already
    lives in that same request path.

Contents:
  AntiReplayWindowBase    : ABC — check_and_mark(session_id, iv) -> bool
  InMemoryAntiReplayWindow: in-process, LRU-bounded + TTL, single process
  RedisAntiReplayWindow   : Redis-backed, for multi-replica servers
  AntiReplayWindowFactory : selects the backend from STLS_ANTI_REPLAY_BACKEND

Environment variables:
  STLS_ANTI_REPLAY_BACKEND           memory (default) | redis
  STLS_ANTI_REPLAY_WINDOW_SECONDS    how long a seen IV is remembered
                                     (default 300)
  STLS_ANTI_REPLAY_REDIS_URL         redis://localhost:6379
  STLS_ANTI_REPLAY_REDIS_NAMESPACE   stls:ar  (Redis key prefix)
  STLS_ANTI_REPLAY_CACHE_MAX         in-memory backend only — LRU bound
                                     on tracked (session_id, iv) pairs
                                     (default 100000; this tracks every
                                     message, not every session, so it
                                     needs a much higher ceiling than
                                     SessionCache/PendingChallengeCache).
                                     Evicting an entry before its TTL
                                     expires (cache full under load) logs
                                     a throttled warning: the effective
                                     replay-protection window is shrinking
                                     below STLS_ANTI_REPLAY_WINDOW_SECONDS.
                                     Raise this, or switch to the redis
                                     backend (no artificial cap), if seen.

Both backends are `async def`, for the same interface-uniformity reason
PendingChallengeCacheBase's methods are (see that module's docstring):
InMemoryAntiReplayWindow does no real I/O, but Python has no
await-tolerant syntax for a caller that doesn't statically know which
backend it has.
"""

from __future__ import annotations

import logging
import os
import time
from abc import ABC, abstractmethod
from collections import OrderedDict
from typing import Optional

logger = logging.getLogger(__name__)

__all__ = [
    "AntiReplayWindowBase",
    "InMemoryAntiReplayWindow",
    "RedisAntiReplayWindow",
    "AntiReplayWindowFactory",
]


class AntiReplayWindowBase(ABC):
    """
    Common interface for the anti-replay window. Implementations:
    InMemoryAntiReplayWindow, RedisAntiReplayWindow. Backend selected by
    AntiReplayWindowFactory.build().
    """

    @abstractmethod
    async def check_and_mark(self, session_id: str, iv: bytes) -> bool:
        """
        Atomically checks whether (session_id, iv) has been seen before
        within the configured window, and marks it as seen if not.

        Returns:
            True  — not seen before (now marked seen; caller should proceed).
            False — already seen (replay detected; caller should reject).
        """


class InMemoryAntiReplayWindow(AntiReplayWindowBase):
    """
    (session_id, iv) -> expiry monotonic timestamp, LRU-bounded, single
    process. Does not survive a process restart nor a multi-replica
    scale-out — for multi-replica servers use RedisAntiReplayWindow.
    """

    def __init__(self, window_seconds: Optional[int] = None, max_size: Optional[int] = None) -> None:
        if window_seconds is None:
            window_seconds = int(os.getenv("STLS_ANTI_REPLAY_WINDOW_SECONDS", "300"))
        if not isinstance(window_seconds, int) or window_seconds <= 0:
            raise ValueError(
                f"InMemoryAntiReplayWindow window_seconds must be a positive integer, got {window_seconds!r}"
            )
        if max_size is None:
            max_size = int(os.getenv("STLS_ANTI_REPLAY_CACHE_MAX", "100000"))
        if not isinstance(max_size, int) or max_size <= 0:
            raise ValueError(
                f"InMemoryAntiReplayWindow max_size must be a positive integer, got {max_size!r}"
            )
        self._window: int = window_seconds
        self._max_size: int = max_size
        self._store: "OrderedDict[str, float]" = OrderedDict()
        self._last_early_eviction_warn: float = 0.0

    @staticmethod
    def _key(session_id: str, iv: bytes) -> str:
        return f"{session_id}:{iv.hex()}"

    # Minimum gap between "evicted before expiry" warnings, so sustained
    # capacity pressure logs one periodic signal instead of one line per
    # evicted message.
    _EARLY_EVICTION_WARN_THROTTLE_SECONDS = 10.0

    def _make_room(self, now: float) -> None:
        while len(self._store) >= self._max_size:
            _oldest_key, oldest_expiry = next(iter(self._store.items()))
            if (
                oldest_expiry > now
                and now - self._last_early_eviction_warn >= self._EARLY_EVICTION_WARN_THROTTLE_SECONDS
            ):
                logger.warning(
                    "InMemoryAntiReplayWindow: evicting a not-yet-expired entry because "
                    "STLS_ANTI_REPLAY_CACHE_MAX (%s) was reached — the effective "
                    "replay-protection window is shrinking below "
                    "STLS_ANTI_REPLAY_WINDOW_SECONDS under this load; increase "
                    "STLS_ANTI_REPLAY_CACHE_MAX or switch STLS_ANTI_REPLAY_BACKEND=redis",
                    self._max_size,
                )
                self._last_early_eviction_warn = now
            self._store.popitem(last=False)

    async def check_and_mark(self, session_id: str, iv: bytes) -> bool:
        key = self._key(session_id, iv)
        now = time.monotonic()
        expiry = self._store.get(key)
        if expiry is not None and now < expiry:
            logger.warning(
                "InMemoryAntiReplayWindow: replay detected for session_id=%s", session_id,
            )
            return False
        self._store.pop(key, None)
        self._make_room(now)
        self._store[key] = now + self._window
        return True

    def __len__(self) -> int:
        return len(self._store)


# ---------------------------------------------------------------------------
# RedisAntiReplayWindow — Redis backend for multi-replica servers
# ---------------------------------------------------------------------------

class RedisAntiReplayWindow(AntiReplayWindowBase):
    """
    (session_id, iv) tracked on Redis, for multi-replica server
    deployments: an IV seen by one replica must be visible to whichever
    replica handles a replayed copy of the same envelope.

    Redis layout:
      {prefix}:{session_id}:{iv_hex}  ->  "1"   TTL = window_seconds

    check_and_mark() uses SET NX EX in a single round trip — atomically
    both the "has this been seen" check and the "mark it seen" write,
    so two concurrent requests (even on different replicas) replaying
    the same envelope can never both pass.

    Uses redis.asyncio (not the synchronous redis-py client) — same
    non-blocking-event-loop reasoning as RedisPendingChallengeCache
    (issue #105); see that class's docstring in
    stls_core_identity_challenge_cache.py.
    """

    def __init__(
        self,
        redis_url: str = "redis://localhost:6379",
        prefix: str = "stls:ar",
        window_seconds: int = 300,
    ) -> None:
        try:
            from redis.asyncio import Redis
        except ImportError as exc:
            raise ImportError(
                "redis>=7.4.0 is required for STLS_ANTI_REPLAY_BACKEND=redis. "
                "Install it with: pip install 'redis>=7.4.0'"
            ) from exc

        if not isinstance(window_seconds, int) or window_seconds <= 0:
            raise ValueError(
                f"RedisAntiReplayWindow window_seconds must be a positive integer, got {window_seconds!r}"
            )

        self._r = Redis.from_url(redis_url, decode_responses=True)
        self._prefix = prefix
        self._window = window_seconds

        logger.info(
            "RedisAntiReplayWindow initialized: prefix=%s url=%s window=%ds",
            prefix, redis_url, window_seconds,
        )

    def _key(self, session_id: str, iv: bytes) -> str:
        return f"{self._prefix}:{session_id}:{iv.hex()}"

    async def check_and_mark(self, session_id: str, iv: bytes) -> bool:
        accepted = await self._r.set(self._key(session_id, iv), "1", nx=True, ex=self._window)
        if not accepted:
            logger.warning(
                "RedisAntiReplayWindow: replay detected for session_id=%s", session_id,
            )
            return False
        return True


# ---------------------------------------------------------------------------
# AntiReplayWindowFactory
# ---------------------------------------------------------------------------

class AntiReplayWindowFactory:
    """
    Builds the AntiReplayWindow backend based on STLS_ANTI_REPLAY_BACKEND.
    See the module docstring for the full list of environment variables.
    """

    @staticmethod
    def build(window_seconds: Optional[int] = None) -> AntiReplayWindowBase:
        """
        Args:
            window_seconds: Overrides STLS_ANTI_REPLAY_WINDOW_SECONDS for
                             both backends (default 300 if neither is given).
        """
        backend = os.getenv("STLS_ANTI_REPLAY_BACKEND", "memory").strip().lower()
        effective_window = (
            window_seconds if window_seconds is not None
            else int(os.getenv("STLS_ANTI_REPLAY_WINDOW_SECONDS", "300"))
        )

        if backend == "redis":
            url = os.getenv("STLS_ANTI_REPLAY_REDIS_URL", "redis://localhost:6379")
            prefix = os.getenv("STLS_ANTI_REPLAY_REDIS_NAMESPACE", "stls:ar")
            return RedisAntiReplayWindow(redis_url=url, prefix=prefix, window_seconds=effective_window)

        if backend == "memory":
            return InMemoryAntiReplayWindow(window_seconds=effective_window)

        raise ValueError(
            f"STLS_ANTI_REPLAY_BACKEND='{backend}' not recognized. "
            "Supported values: 'memory' (default), 'redis'."
        )

"""
stls_core_identity_challenge_cache.py
--------------------------------------
PendingChallengeCache — bounded, atomic-pop pending-challenge store shared
by stls-mcp's _AuthGateASGI and stls-a2a's SecureA2AHTTPMiddleware
(issue #103). Factored out of both (previously a plain
Dict[str, Tuple[str, float]] duplicated in each package) to fix two
related gaps in one place:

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

Multi-replica sharing (Redis-backed) is a separate, bigger lift — out of
scope here by design (see issue #105): this stays a single-process,
in-memory structure, same posture as before this existed.
"""

from __future__ import annotations

import logging
import os
from collections import OrderedDict
from typing import Optional, Tuple

logger = logging.getLogger(__name__)

__all__ = ["PendingChallengeCache"]


class PendingChallengeCache:
    """
    session_id -> (challenge, minted_at_monotonic), LRU-bounded.

    Deliberately exposes only issue()/pop()/restore_if_absent() — no
    get() — so a future caller can't reintroduce the read-then-pop race
    this was built to close.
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

    def issue(self, session_id: str, challenge: str, minted_at: float) -> None:
        """Mints/overwrites the pending challenge for session_id. Evicts
        the oldest pending entry first (LRU) if already at capacity."""
        self._store.pop(session_id, None)
        self._make_room()
        self._store[session_id] = (challenge, minted_at)

    def pop(self, session_id: str) -> Optional[Tuple[str, float]]:
        """Atomically removes and returns the pending challenge for
        session_id, or None if there isn't one. The read and the removal
        are the SAME dict.pop() call — nothing can observe the entry
        between "it's there" and "it's gone" (issue #103)."""
        return self._store.pop(session_id, None)

    def restore_if_absent(self, session_id: str, entry: Tuple[str, float]) -> None:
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

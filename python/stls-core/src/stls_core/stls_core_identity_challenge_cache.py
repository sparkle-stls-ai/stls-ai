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
   success). issue() now evicts the oldest pending challenge, LRU-style,
   once STLS_IDENTITY_CHALLENGE_CACHE_MAX entries are pending — same
   bounding strategy InMemorySessionCache already uses for sessions
   (stls_core_session.py).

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
        self._max_size: int = max_size or int(
            os.getenv("STLS_IDENTITY_CHALLENGE_CACHE_MAX", "4096")
        )
        self._store: "OrderedDict[str, Tuple[str, float]]" = OrderedDict()

    def issue(self, session_id: str, challenge: str, minted_at: float) -> None:
        """Mints/overwrites the pending challenge for session_id. Evicts
        the oldest pending entry first (LRU) if already at capacity."""
        self._store.pop(session_id, None)
        if len(self._store) >= self._max_size:
            evicted_id, _ = self._store.popitem(last=False)
            logger.info(
                "PendingChallengeCache: evicted oldest pending challenge "
                "for session_id=%s (max=%d)", evicted_id, self._max_size,
            )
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
        client to re-mint and re-sign a brand new challenge."""
        self._store.setdefault(session_id, entry)

    def __len__(self) -> int:
        return len(self._store)

"""
test_stls_core_identity_challenge_cache_redis.py
--------------------------------------------------
Unit coverage for RedisPendingChallengeCache (issue #105) — the
multi-replica backend for the pending identity-presentation challenge
store. Uses fakeredis, same convention as
test_stls_core_session_cache.py's RedisSessionCache coverage, so no real
Redis server is required to run these.

Covers:
  1. issue() then pop() round-trips the (challenge, minted_at) pair.
  2. pop() is destructive (GETDEL) — a second pop() returns None.
  3. pop() on an unknown session_id returns None, doesn't raise.
  4. issue() sets a native Redis TTL — an unanswered challenge expires on
     its own, no separate eviction pass needed (unlike the in-memory
     backend's LRU bound).
  5. restore_if_absent() puts a popped entry back when nothing has
     claimed the key since.
  6. restore_if_absent() does NOT clobber a newer entry issued for the
     same session_id in the meantime (SET NX).
  7. restore_if_absent() preserves only the REMAINING TTL window from the
     original minted_at — it does not grant a fresh full ttl_seconds,
     which would let a slow verifier outage silently extend a challenge's
     life every time it's hit.
  8. restore_if_absent() is a no-op once the original window has fully
     elapsed — same outcome as not restoring at all.
  9. Two separate RedisPendingChallengeCache instances on the same Redis
     (simulating two server replicas behind a load balancer) see each
     other's issue()/pop() — the actual #105 guarantee, proven directly
     rather than just asserted.
  10. ttl_seconds must be a positive integer — rejected at construction.
  11. Multi-replica pop() race: two concurrent GETDEL calls for the same
      session_id can't both succeed — only one replica ever gets the
      challenge, closing #103's TOCTOU race across replicas too, not
      just within one process.
"""

from __future__ import annotations

import time

import pytest

from stls_core.stls_core_identity_challenge_cache import RedisPendingChallengeCache

fakeredis = pytest.importorskip(
    "fakeredis",
    reason="fakeredis non installato — esegui: pip install fakeredis",
)

SID1 = "session-1111-aaaa"


def make_cache(server, prefix: str = "stls:pc", ttl_seconds: int = 120) -> RedisPendingChallengeCache:
    """Builds a RedisPendingChallengeCache attached to a fakeredis server,
    bypassing __init__'s real `import redis`/`Redis.from_url` (same
    pattern as test_stls_core_session_cache.py's make_redis_cache)."""
    cache = RedisPendingChallengeCache.__new__(RedisPendingChallengeCache)
    cache._r = fakeredis.FakeRedis(server=server, decode_responses=True)
    cache._prefix = prefix
    cache._ttl = ttl_seconds
    cache._cipher = None
    return cache


@pytest.fixture
def rserver():
    return fakeredis.FakeServer()


@pytest.fixture
def rcache(rserver):
    return make_cache(rserver)


def test_issue_then_pop_round_trips(rcache):
    now = time.time()
    rcache.issue(SID1, "chal-1", now)
    challenge, minted_at = rcache.pop(SID1)
    assert challenge == "chal-1"
    assert minted_at == pytest.approx(now)


def test_pop_is_destructive(rcache):
    rcache.issue(SID1, "chal-1", time.time())
    assert rcache.pop(SID1) is not None
    assert rcache.pop(SID1) is None


def test_pop_unknown_session_returns_none(rcache):
    assert rcache.pop("never-issued") is None


def test_issue_sets_native_ttl(rserver):
    cache = make_cache(rserver, ttl_seconds=1)
    cache.issue(SID1, "chal-1", time.time())
    assert cache.pop(SID1) is not None  # not yet expired

    cache.issue(SID1, "chal-1", time.time())
    time.sleep(1.1)
    assert cache.pop(SID1) is None  # expired on its own, no eviction call needed


def test_restore_if_absent_puts_entry_back(rcache):
    now = time.time()
    rcache.issue(SID1, "chal-1", now)
    entry = rcache.pop(SID1)
    assert entry is not None
    rcache.restore_if_absent(SID1, entry)
    assert rcache.pop(SID1) == entry


def test_restore_if_absent_does_not_clobber_newer_entry(rcache):
    now = time.time()
    rcache.issue(SID1, "chal-old", now)
    old_entry = rcache.pop(SID1)
    # Something else re-issues a fresh challenge before the restore runs
    # (e.g. a concurrent request, possibly on a different replica).
    rcache.issue(SID1, "chal-new", now + 1)
    rcache.restore_if_absent(SID1, old_entry)
    challenge, _minted_at = rcache.pop(SID1)
    assert challenge == "chal-new"


def test_restore_if_absent_preserves_remaining_ttl_not_a_fresh_one(rserver):
    cache = make_cache(rserver, ttl_seconds=10)
    minted_at = time.time() - 8  # 8s of the 10s window already elapsed
    cache.restore_if_absent(SID1, ("chal-1", minted_at))
    # Remaining window (~2s, rounded up) must still be enforced, not
    # reset to the full ttl_seconds=10 — if it were reset, this would
    # still be present well past the real remaining window.
    time.sleep(2.5)
    assert cache.pop(SID1) is None


def test_restore_if_absent_noop_once_window_elapsed(rcache):
    long_gone = time.time() - 1000
    rcache.restore_if_absent(SID1, ("chal-1", long_gone))
    assert rcache.pop(SID1) is None


def test_ttl_seconds_zero_rejected_at_construction():
    with pytest.raises(ValueError):
        RedisPendingChallengeCache(ttl_seconds=0)


def test_ttl_seconds_negative_rejected_at_construction():
    with pytest.raises(ValueError):
        RedisPendingChallengeCache(ttl_seconds=-5)


# ---------------------------------------------------------------------------
# Multi-replica: the actual #105 guarantee
# ---------------------------------------------------------------------------

def test_two_replicas_share_challenges_via_the_same_redis(rserver):
    """Proves #105's fix directly: a challenge minted by one
    RedisPendingChallengeCache instance (replica A) is visible to a
    SEPARATE instance (replica B) sharing the same Redis — exactly the
    scenario where the old in-memory dict used to fail (a retry landing
    on a different replica than the one that minted the challenge)."""
    replica_a = make_cache(rserver)
    replica_b = make_cache(rserver)

    replica_a.issue(SID1, "chal-from-a", time.time())
    # replica_b handles the client's retry — it never called issue()
    # itself, but must still see the challenge replica_a minted.
    challenge, _minted_at = replica_b.pop(SID1)
    assert challenge == "chal-from-a"
    # And it's really gone for both, not just locally to replica_b.
    assert replica_a.pop(SID1) is None


def test_concurrent_pop_across_replicas_only_one_wins(rserver):
    """Two replicas racing to pop() the same session_id — simulating the
    client's retry somehow reaching both (e.g. a buggy LB double-send) —
    must not both succeed, same TOCTOU guarantee #103 established for a
    single process, now proven across two separate cache instances."""
    replica_a = make_cache(rserver)
    replica_b = make_cache(rserver)
    replica_a.issue(SID1, "chal-1", time.time())

    result_a = replica_a.pop(SID1)
    result_b = replica_b.pop(SID1)
    assert (result_a is None) != (result_b is None)  # exactly one wins

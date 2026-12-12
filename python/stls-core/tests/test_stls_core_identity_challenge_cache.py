"""
test_stls_core_identity_challenge_cache.py
--------------------------------------------
Unit coverage for PendingChallengeCache (issue #103), factored out of
stls-mcp's _AuthGateASGI and stls-a2a's SecureA2AHTTPMiddleware.

issue()/pop()/restore_if_absent() are `async def` (issue #105, for
interface parity with RedisPendingChallengeCache — see
stls_core_identity_challenge_cache.py's module docstring for why). No
real I/O happens in this in-memory backend, so the tests below just
`await` everything; construction-only tests (8-9) stay plain sync
functions.

Covers:
  1. issue() then pop() round-trips the (challenge, minted_at) pair.
  2. pop() is destructive — a second pop() on the same session_id
     returns None (this IS the fix: no caller can read the same entry
     twice, which is what let two concurrent requests both succeed
     before).
  3. pop() on an unknown session_id returns None, doesn't raise.
  4. restore_if_absent() puts a popped entry back when nothing has
     claimed the key since.
  5. restore_if_absent() does NOT clobber a newer entry that was
     issued for the same session_id in the meantime.
  6. issue() evicts the oldest pending entry (LRU) once max_size is
     reached, bounding the cache's growth.
  7. restore_if_absent() ALSO respects the bound — evicting a
     different, older entry if needed rather than growing past
     max_size (regression: an earlier version only enforced the bound
     in issue(), so a burst of restores after verifier errors could
     push the cache to 2x its configured max).
  8. max_size must be a positive integer — rejected (ValueError) at
     construction otherwise, both when passed explicitly and when
     read from STLS_IDENTITY_CHALLENGE_CACHE_MAX (regression: max_size
     0 used to reach an empty-dict popitem() and raise KeyError on the
     very first issue() call instead of failing fast at construction).
  9. max_size=float("nan") passed directly is also rejected — not
     just the env-var string path (regression, found via external
     review: nan compares False to every <= 0 and >= check, so it
     used to slip past the bound check and then silently disable
     eviction in _make_room() too).
"""

from __future__ import annotations

import pytest

from stls_core import PendingChallengeCache


async def test_issue_then_pop_round_trips():
    cache = PendingChallengeCache()
    await cache.issue("sid-1", "chal-1", 100.0)
    assert await cache.pop("sid-1") == ("chal-1", 100.0)


async def test_pop_is_destructive():
    cache = PendingChallengeCache()
    await cache.issue("sid-1", "chal-1", 100.0)
    assert await cache.pop("sid-1") == ("chal-1", 100.0)
    # Second pop on the same session_id: nothing left to read — this is
    # exactly what closes the race (no get() a second caller could use
    # to observe the same, already-claimed entry).
    assert await cache.pop("sid-1") is None


async def test_pop_unknown_session_returns_none():
    cache = PendingChallengeCache()
    assert await cache.pop("never-issued") is None


async def test_restore_if_absent_puts_entry_back():
    cache = PendingChallengeCache()
    await cache.issue("sid-1", "chal-1", 100.0)
    entry = await cache.pop("sid-1")
    assert entry is not None
    await cache.restore_if_absent("sid-1", entry)
    assert await cache.pop("sid-1") == entry


async def test_restore_if_absent_does_not_clobber_newer_entry():
    cache = PendingChallengeCache()
    await cache.issue("sid-1", "chal-old", 100.0)
    old_entry = await cache.pop("sid-1")
    # Something else re-issues a fresh challenge for the same session
    # before the restore runs (e.g. a concurrent request).
    await cache.issue("sid-1", "chal-new", 200.0)
    await cache.restore_if_absent("sid-1", old_entry)
    assert await cache.pop("sid-1") == ("chal-new", 200.0)


async def test_issue_evicts_oldest_once_at_capacity():
    cache = PendingChallengeCache(max_size=2)
    await cache.issue("sid-1", "chal-1", 1.0)
    await cache.issue("sid-2", "chal-2", 2.0)
    assert len(cache) == 2

    await cache.issue("sid-3", "chal-3", 3.0)
    assert len(cache) == 2
    # sid-1 was the oldest, evicted to make room for sid-3.
    assert await cache.pop("sid-1") is None
    assert await cache.pop("sid-2") == ("chal-2", 2.0)
    assert await cache.pop("sid-3") == ("chal-3", 3.0)


async def test_restore_if_absent_respects_the_bound():
    cache = PendingChallengeCache(max_size=2)
    await cache.issue("sid-1", "chal-1", 1.0)
    sid1_entry = await cache.pop("sid-1")
    await cache.issue("sid-2", "chal-2", 2.0)
    # At capacity (sid-2 only, but max_size=2 means "room for 1 more"
    # would already trigger eviction — tighten by filling it exactly).
    await cache.issue("sid-3", "chal-3", 3.0)
    assert len(cache) == 2  # sid-2, sid-3

    # A verifier error for the long-gone sid-1 tries to restore it —
    # must evict something (the oldest, sid-2) rather than grow to 3.
    await cache.restore_if_absent("sid-1", sid1_entry)
    assert len(cache) == 2
    assert await cache.pop("sid-2") is None  # evicted to make room
    assert await cache.pop("sid-1") == ("chal-1", 1.0)
    assert await cache.pop("sid-3") == ("chal-3", 3.0)


def test_max_size_zero_rejected_at_construction():
    with pytest.raises(ValueError):
        PendingChallengeCache(max_size=0)


def test_max_size_negative_rejected_at_construction():
    with pytest.raises(ValueError):
        PendingChallengeCache(max_size=-1)


def test_max_size_from_invalid_env_rejected_at_construction(monkeypatch):
    monkeypatch.setenv("STLS_IDENTITY_CHALLENGE_CACHE_MAX", "0")
    with pytest.raises(ValueError):
        PendingChallengeCache()


def test_max_size_from_non_numeric_env_rejected_at_construction(monkeypatch):
    monkeypatch.setenv("STLS_IDENTITY_CHALLENGE_CACHE_MAX", "not-a-number")
    with pytest.raises(ValueError):
        PendingChallengeCache()


def test_max_size_nan_passed_directly_rejected_at_construction():
    with pytest.raises(ValueError):
        PendingChallengeCache(max_size=float("nan"))


def test_max_size_float_passed_directly_rejected_at_construction():
    with pytest.raises(ValueError):
        PendingChallengeCache(max_size=2.5)

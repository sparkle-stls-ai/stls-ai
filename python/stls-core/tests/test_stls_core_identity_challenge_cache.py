"""
test_stls_core_identity_challenge_cache.py
--------------------------------------------
Unit coverage for PendingChallengeCache (issue #103), factored out of
stls-mcp's _AuthGateASGI and stls-a2a's SecureA2AHTTPMiddleware.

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
"""

from __future__ import annotations

from stls_core import PendingChallengeCache


def test_issue_then_pop_round_trips():
    cache = PendingChallengeCache()
    cache.issue("sid-1", "chal-1", 100.0)
    assert cache.pop("sid-1") == ("chal-1", 100.0)


def test_pop_is_destructive():
    cache = PendingChallengeCache()
    cache.issue("sid-1", "chal-1", 100.0)
    assert cache.pop("sid-1") == ("chal-1", 100.0)
    # Second pop on the same session_id: nothing left to read — this is
    # exactly what closes the race (no get() a second caller could use
    # to observe the same, already-claimed entry).
    assert cache.pop("sid-1") is None


def test_pop_unknown_session_returns_none():
    cache = PendingChallengeCache()
    assert cache.pop("never-issued") is None


def test_restore_if_absent_puts_entry_back():
    cache = PendingChallengeCache()
    cache.issue("sid-1", "chal-1", 100.0)
    entry = cache.pop("sid-1")
    assert entry is not None
    cache.restore_if_absent("sid-1", entry)
    assert cache.pop("sid-1") == entry


def test_restore_if_absent_does_not_clobber_newer_entry():
    cache = PendingChallengeCache()
    cache.issue("sid-1", "chal-old", 100.0)
    old_entry = cache.pop("sid-1")
    # Something else re-issues a fresh challenge for the same session
    # before the restore runs (e.g. a concurrent request).
    cache.issue("sid-1", "chal-new", 200.0)
    cache.restore_if_absent("sid-1", old_entry)
    assert cache.pop("sid-1") == ("chal-new", 200.0)


def test_issue_evicts_oldest_once_at_capacity():
    cache = PendingChallengeCache(max_size=2)
    cache.issue("sid-1", "chal-1", 1.0)
    cache.issue("sid-2", "chal-2", 2.0)
    assert len(cache) == 2

    cache.issue("sid-3", "chal-3", 3.0)
    assert len(cache) == 2
    # sid-1 was the oldest, evicted to make room for sid-3.
    assert cache.pop("sid-1") is None
    assert cache.pop("sid-2") == ("chal-2", 2.0)
    assert cache.pop("sid-3") == ("chal-3", 3.0)

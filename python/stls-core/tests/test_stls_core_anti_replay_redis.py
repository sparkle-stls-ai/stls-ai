"""
test_stls_core_anti_replay_redis.py
--------------------------------------
Unit coverage for RedisAntiReplayWindow (issue #100) — the multi-replica
backend for the anti-replay window. Uses fakeredis's ASYNC server
(FakeAsyncRedis), matching the real class: it runs on redis.asyncio, not
the synchronous redis-py client (same reasoning as
RedisPendingChallengeCache, issue #105). No real Redis server required.

Copertura:
  RR01 — first sighting of (session_id, iv) is accepted
  RR02 — exact replay is rejected
  RR03 — same iv under a DIFFERENT session_id is independently accepted
  RR04 — entry expires on its own via native Redis TTL
  RR05 — window_seconds must be a positive integer
  RR06 — two separate RedisAntiReplayWindow instances on the same Redis
         (simulating two server replicas) see each other's marks — the
         actual multi-replica guarantee, proven directly
  RR07 — concurrent check_and_mark() for the same (session_id, iv) across
         replicas: only ONE ever succeeds (SET NX atomicity)
"""

from __future__ import annotations

import asyncio

import pytest

from stls_core.stls_core_anti_replay import RedisAntiReplayWindow

fakeredis = pytest.importorskip(
    "fakeredis",
    reason="fakeredis non installato — esegui: pip install fakeredis",
)

SID1 = "session-1111"
SID2 = "session-2222"
IV1 = b"\x01" * 12


def make_window(server, prefix: str = "stls:ar", window_seconds: int = 300) -> RedisAntiReplayWindow:
    window = RedisAntiReplayWindow.__new__(RedisAntiReplayWindow)
    window._r = fakeredis.FakeAsyncRedis(server=server, decode_responses=True)
    window._prefix = prefix
    window._window = window_seconds
    return window


@pytest.fixture
def rserver():
    return fakeredis.FakeServer()


@pytest.fixture
def rwindow(rserver):
    return make_window(rserver)


async def test_RR01_first_sighting_accepted(rwindow):
    assert await rwindow.check_and_mark(SID1, IV1) is True


async def test_RR02_exact_replay_rejected(rwindow):
    assert await rwindow.check_and_mark(SID1, IV1) is True
    assert await rwindow.check_and_mark(SID1, IV1) is False


async def test_RR03_same_iv_different_session_independently_accepted(rwindow):
    assert await rwindow.check_and_mark(SID1, IV1) is True
    assert await rwindow.check_and_mark(SID2, IV1) is True


async def test_RR04_entry_expires_via_native_ttl(rserver):
    window = make_window(rserver, window_seconds=1)
    assert await window.check_and_mark(SID1, IV1) is True
    await asyncio.sleep(1.1)
    assert await window.check_and_mark(SID1, IV1) is True  # expired on its own


def test_RR05_rejects_non_positive_window_seconds():
    with pytest.raises(ValueError):
        RedisAntiReplayWindow.__init__(
            RedisAntiReplayWindow.__new__(RedisAntiReplayWindow), window_seconds=0,
        )


async def test_RR06_two_replicas_see_each_others_marks(rserver):
    replica_a = make_window(rserver)
    replica_b = make_window(rserver)
    assert await replica_a.check_and_mark(SID1, IV1) is True
    # replica_b independently sees the mark replica_a made — the actual
    # multi-replica guarantee this backend exists to provide.
    assert await replica_b.check_and_mark(SID1, IV1) is False


async def test_RR07_concurrent_replay_across_replicas_only_one_wins(rserver):
    replica_a = make_window(rserver)
    replica_b = make_window(rserver)
    results = await asyncio.gather(
        replica_a.check_and_mark(SID1, IV1),
        replica_b.check_and_mark(SID1, IV1),
    )
    assert sorted(results) == [False, True]

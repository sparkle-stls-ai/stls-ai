"""
test_stls_core_anti_replay.py
-------------------------------
Unit tests for InMemoryAntiReplayWindow and AntiReplayWindowFactory
(issue #100). See tests/test_stls_core_anti_replay_redis.py for the
Redis backend.

Copertura:
  R01 — first sighting of (session_id, iv) is accepted
  R02 — exact replay (same session_id, same iv) is rejected
  R03 — same iv under a DIFFERENT session_id is independently accepted
        (scoped per session_id, not globally)
  R04 — different iv, same session_id is independently accepted
  R05 — entry expires after window_seconds — a "replay" past the window
        is accepted again (documented limitation of any bounded window)
  R06 — LRU bound: oldest entries evicted once max_size is reached
  R07 — window_seconds/max_size must be a positive integer
  R08 — AntiReplayWindowFactory.build() defaults to memory backend
  R09 — AntiReplayWindowFactory.build() rejects an unknown backend
"""

import os
import time

import pytest

from stls_core.stls_core_anti_replay import AntiReplayWindowFactory, InMemoryAntiReplayWindow

SID1 = "session-1111"
SID2 = "session-2222"
IV1 = b"\x01" * 12
IV2 = b"\x02" * 12


def make_window(window_seconds: int = 300, max_size: int = 100000) -> InMemoryAntiReplayWindow:
    return InMemoryAntiReplayWindow(window_seconds=window_seconds, max_size=max_size)


async def test_R01_first_sighting_accepted():
    window = make_window()
    assert await window.check_and_mark(SID1, IV1) is True


async def test_R02_exact_replay_rejected():
    window = make_window()
    assert await window.check_and_mark(SID1, IV1) is True
    assert await window.check_and_mark(SID1, IV1) is False


async def test_R03_same_iv_different_session_independently_accepted():
    window = make_window()
    assert await window.check_and_mark(SID1, IV1) is True
    assert await window.check_and_mark(SID2, IV1) is True


async def test_R04_different_iv_same_session_independently_accepted():
    window = make_window()
    assert await window.check_and_mark(SID1, IV1) is True
    assert await window.check_and_mark(SID1, IV2) is True


async def test_R05_entry_expires_after_window(monkeypatch):
    window = make_window(window_seconds=1)
    assert await window.check_and_mark(SID1, IV1) is True
    fake_now = time.monotonic() + 1.5
    monkeypatch.setattr(time, "monotonic", lambda: fake_now)
    assert await window.check_and_mark(SID1, IV1) is True  # window elapsed — treated as new


async def test_R06_lru_bound_evicts_oldest():
    window = make_window(window_seconds=300, max_size=2)
    await window.check_and_mark(SID1, IV1)
    await window.check_and_mark(SID1, IV2)
    await window.check_and_mark(SID2, IV1)  # evicts (SID1, IV1), the oldest
    assert len(window) == 2
    # (SID1, IV1) was evicted — replaying it now looks "new" again
    assert await window.check_and_mark(SID1, IV1) is True


@pytest.mark.parametrize("kwarg,value", [
    ("window_seconds", 0),
    ("window_seconds", -1),
    ("max_size", 0),
    ("max_size", -5),
])
def test_R07_rejects_non_positive_integers(kwarg, value):
    kwargs = {"window_seconds": 300, "max_size": 100}
    kwargs[kwarg] = value
    with pytest.raises(ValueError):
        InMemoryAntiReplayWindow(**kwargs)


def test_R08_factory_defaults_to_memory_backend(monkeypatch):
    monkeypatch.delenv("STLS_ANTI_REPLAY_BACKEND", raising=False)
    window = AntiReplayWindowFactory.build()
    assert isinstance(window, InMemoryAntiReplayWindow)


def test_R09_factory_rejects_unknown_backend(monkeypatch):
    monkeypatch.setenv("STLS_ANTI_REPLAY_BACKEND", "carrier-pigeon")
    with pytest.raises(ValueError, match="not recognized"):
        AntiReplayWindowFactory.build()

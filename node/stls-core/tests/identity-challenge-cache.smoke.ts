/**
 * identity-challenge-cache.smoke.ts
 * -----------------------------------
 * Node mirror of
 * python/stls-core/tests/test_stls_core_identity_challenge_cache.py.
 * Unit coverage for PendingChallengeCache (issue #103).
 */

import assert from "node:assert/strict";
import { PendingChallengeCache } from "../src/identity-challenge-cache.js";

function main(): void {
  // 1 — issue() then pop() round-trips the entry
  {
    const cache = new PendingChallengeCache();
    cache.issue("sid-1", "chal-1", 100);
    assert.deepEqual(cache.pop("sid-1"), { challenge: "chal-1", mintedAt: 100 });
    console.log("OK: 1 issue() then pop() round-trips the entry");
  }

  // 2 — pop() is destructive
  {
    const cache = new PendingChallengeCache();
    cache.issue("sid-1", "chal-1", 100);
    assert.deepEqual(cache.pop("sid-1"), { challenge: "chal-1", mintedAt: 100 });
    assert.equal(cache.pop("sid-1"), undefined);
    console.log("OK: 2 pop() is destructive — a second pop() finds nothing");
  }

  // 3 — pop() on an unknown sessionId returns undefined
  {
    const cache = new PendingChallengeCache();
    assert.equal(cache.pop("never-issued"), undefined);
    console.log("OK: 3 pop() on an unknown sessionId returns undefined");
  }

  // 4 — restoreIfAbsent() puts a popped entry back
  {
    const cache = new PendingChallengeCache();
    cache.issue("sid-1", "chal-1", 100);
    const entry = cache.pop("sid-1");
    assert.ok(entry);
    cache.restoreIfAbsent("sid-1", entry!);
    assert.deepEqual(cache.pop("sid-1"), entry);
    console.log("OK: 4 restoreIfAbsent() puts a popped entry back");
  }

  // 5 — restoreIfAbsent() does not clobber a newer entry
  {
    const cache = new PendingChallengeCache();
    cache.issue("sid-1", "chal-old", 100);
    const oldEntry = cache.pop("sid-1")!;
    // Something else re-issues a fresh challenge before the restore runs.
    cache.issue("sid-1", "chal-new", 200);
    cache.restoreIfAbsent("sid-1", oldEntry);
    assert.deepEqual(cache.pop("sid-1"), { challenge: "chal-new", mintedAt: 200 });
    console.log("OK: 5 restoreIfAbsent() does not clobber a newer entry");
  }

  // 6 — issue() evicts the oldest entry once at capacity
  {
    const cache = new PendingChallengeCache(2);
    cache.issue("sid-1", "chal-1", 1);
    cache.issue("sid-2", "chal-2", 2);
    assert.equal(cache.size, 2);

    cache.issue("sid-3", "chal-3", 3);
    assert.equal(cache.size, 2);
    assert.equal(cache.pop("sid-1"), undefined);
    assert.deepEqual(cache.pop("sid-2"), { challenge: "chal-2", mintedAt: 2 });
    assert.deepEqual(cache.pop("sid-3"), { challenge: "chal-3", mintedAt: 3 });
    console.log("OK: 6 issue() evicts the oldest entry once at capacity");
  }

  // 7 — restoreIfAbsent() ALSO respects the bound
  {
    const cache = new PendingChallengeCache(2);
    cache.issue("sid-1", "chal-1", 1);
    const sid1Entry = cache.pop("sid-1")!;
    cache.issue("sid-2", "chal-2", 2);
    cache.issue("sid-3", "chal-3", 3);
    assert.equal(cache.size, 2); // sid-2, sid-3

    // A verifier error for the long-gone sid-1 tries to restore it —
    // must evict something (the oldest, sid-2) rather than grow to 3.
    cache.restoreIfAbsent("sid-1", sid1Entry);
    assert.equal(cache.size, 2);
    assert.equal(cache.pop("sid-2"), undefined); // evicted to make room
    assert.deepEqual(cache.pop("sid-1"), { challenge: "chal-1", mintedAt: 1 });
    assert.deepEqual(cache.pop("sid-3"), { challenge: "chal-3", mintedAt: 3 });
    console.log("OK: 7 restoreIfAbsent() also respects the bound");
  }

  // 8 — maxSize must be a positive integer
  {
    assert.throws(() => new PendingChallengeCache(0));
    assert.throws(() => new PendingChallengeCache(-1));
    console.log("OK: 8a explicit maxSize 0/-1 rejected at construction");

    const prevEnv = process.env.STLS_IDENTITY_CHALLENGE_CACHE_MAX;
    try {
      process.env.STLS_IDENTITY_CHALLENGE_CACHE_MAX = "0";
      assert.throws(() => new PendingChallengeCache());
      process.env.STLS_IDENTITY_CHALLENGE_CACHE_MAX = "not-a-number";
      assert.throws(() => new PendingChallengeCache());
      console.log("OK: 8b invalid/non-numeric env value rejected at construction");
    } finally {
      if (prevEnv === undefined) {
        delete process.env.STLS_IDENTITY_CHALLENGE_CACHE_MAX;
      } else {
        process.env.STLS_IDENTITY_CHALLENGE_CACHE_MAX = prevEnv;
      }
    }
  }

  console.log("\nAll identity-challenge-cache.smoke.ts checks passed.");
}

main();

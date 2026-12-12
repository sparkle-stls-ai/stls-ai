/**
 * identity-challenge-cache-redis.smoke.ts
 * -----------------------------------------
 * Coverage for RedisPendingChallengeCache (issue #105) — the
 * multi-replica backend for the pending identity-presentation challenge
 * store. Node mirror of
 * python/stls-core/tests/test_stls_core_identity_challenge_cache_redis.py.
 *
 * Needs a real Redis (no in-memory mock is used in this package, see
 * session.smoke.ts) — TEST_REDIS_URL, default redis://localhost:6399,
 * same convention as the existing Redis-backed smoke tests.
 */

import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { RedisPendingChallengeCache } from "../src/identity-challenge-cache-redis.js";

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

const SID1 = "session-1111-aaaa";
const redisUrl = process.env.TEST_REDIS_URL ?? "redis://localhost:6399";

async function main(): Promise<void> {
  const prefix = `stls:pc:test-${randomBytes(4).toString("hex")}`;

  // 1 — issue() then pop() round-trips the entry
  {
    const cache = await RedisPendingChallengeCache.connect({ url: redisUrl, prefix });
    try {
      const mintedAt = Date.now();
      await cache.issue(SID1, "chal-1", mintedAt);
      assert.deepEqual(await cache.pop(SID1), { challenge: "chal-1", mintedAt });
      console.log("OK: 1 issue() then pop() round-trips the entry");
    } finally {
      await cache.close();
    }
  }

  // 2 — pop() is destructive (GETDEL)
  {
    const cache = await RedisPendingChallengeCache.connect({ url: redisUrl, prefix });
    try {
      await cache.issue(SID1, "chal-1", Date.now());
      assert.notEqual(await cache.pop(SID1), undefined);
      assert.equal(await cache.pop(SID1), undefined);
      console.log("OK: 2 pop() is destructive — a second pop() finds nothing");
    } finally {
      await cache.close();
    }
  }

  // 3 — pop() on an unknown sessionId returns undefined
  {
    const cache = await RedisPendingChallengeCache.connect({ url: redisUrl, prefix });
    try {
      assert.equal(await cache.pop("never-issued"), undefined);
      console.log("OK: 3 pop() on an unknown sessionId returns undefined");
    } finally {
      await cache.close();
    }
  }

  // 4 — issue() sets a native Redis TTL: an unanswered challenge expires
  //     on its own, no separate eviction pass needed.
  {
    const cache = await RedisPendingChallengeCache.connect({ url: redisUrl, prefix, ttlSeconds: 1 });
    try {
      await cache.issue(SID1, "chal-1", Date.now());
      await sleep(1100);
      assert.equal(await cache.pop(SID1), undefined);
      console.log("OK: 4 issue() sets a native Redis TTL — expires on its own");
    } finally {
      await cache.close();
    }
  }

  // 5 — restoreIfAbsent() puts a popped entry back
  {
    const cache = await RedisPendingChallengeCache.connect({ url: redisUrl, prefix });
    try {
      const mintedAt = Date.now();
      await cache.issue(SID1, "chal-1", mintedAt);
      const entry = await cache.pop(SID1);
      assert.ok(entry);
      await cache.restoreIfAbsent(SID1, entry!);
      assert.deepEqual(await cache.pop(SID1), entry);
      console.log("OK: 5 restoreIfAbsent() puts a popped entry back");
    } finally {
      await cache.close();
    }
  }

  // 6 — restoreIfAbsent() does not clobber a newer entry (SET NX)
  {
    const cache = await RedisPendingChallengeCache.connect({ url: redisUrl, prefix });
    try {
      const oldMintedAt = Date.now();
      await cache.issue(SID1, "chal-old", oldMintedAt);
      const oldEntry = (await cache.pop(SID1))!;
      // Something else re-issues a fresh challenge before the restore
      // runs (e.g. a concurrent request, possibly on a different replica).
      await cache.issue(SID1, "chal-new", Date.now());
      await cache.restoreIfAbsent(SID1, oldEntry);
      const { challenge } = (await cache.pop(SID1))!;
      assert.equal(challenge, "chal-new");
      console.log("OK: 6 restoreIfAbsent() does not clobber a newer entry");
    } finally {
      await cache.close();
    }
  }

  // 7 — restoreIfAbsent() preserves only the REMAINING ttl window, not a
  //     fresh ttlSeconds — otherwise a slow verifier outage could
  //     silently extend a challenge's life every time it's hit.
  {
    const cache = await RedisPendingChallengeCache.connect({ url: redisUrl, prefix, ttlSeconds: 10 });
    try {
      const mintedAt = Date.now() - 8000; // 8s of the 10s window already elapsed
      await cache.restoreIfAbsent(SID1, { challenge: "chal-1", mintedAt });
      await sleep(2500); // remaining (~2s, rounded up) must already be gone
      assert.equal(await cache.pop(SID1), undefined);
      console.log("OK: 7 restoreIfAbsent() preserves remaining TTL, not a fresh one");
    } finally {
      await cache.close();
    }
  }

  // 8 — restoreIfAbsent() is a no-op once the original window has fully elapsed
  {
    const cache = await RedisPendingChallengeCache.connect({ url: redisUrl, prefix });
    try {
      await cache.restoreIfAbsent(SID1, { challenge: "chal-1", mintedAt: Date.now() - 1_000_000 });
      assert.equal(await cache.pop(SID1), undefined);
      console.log("OK: 8 restoreIfAbsent() is a no-op once the window has elapsed");
    } finally {
      await cache.close();
    }
  }

  // 9 — two separate instances on the same Redis (simulating two server
  //     replicas) see each other's issue()/pop() — the actual #105
  //     guarantee, proven directly.
  {
    const replicaA = await RedisPendingChallengeCache.connect({ url: redisUrl, prefix });
    const replicaB = await RedisPendingChallengeCache.connect({ url: redisUrl, prefix });
    try {
      await replicaA.issue(SID1, "chal-from-a", Date.now());
      const { challenge } = (await replicaB.pop(SID1))!;
      assert.equal(challenge, "chal-from-a");
      assert.equal(await replicaA.pop(SID1), undefined); // really gone, not just locally to B
      console.log("OK: 9 two replicas share challenges via the same Redis");
    } finally {
      await replicaA.close();
      await replicaB.close();
    }
  }

  // 10 — ttlSeconds must be a positive integer
  {
    await assert.rejects(() => RedisPendingChallengeCache.connect({ url: redisUrl, prefix, ttlSeconds: 0 }));
    await assert.rejects(() => RedisPendingChallengeCache.connect({ url: redisUrl, prefix, ttlSeconds: -5 }));
    console.log("OK: 10 ttlSeconds must be a positive integer, rejected otherwise");
  }

  console.log("\nAll identity-challenge-cache-redis.smoke.ts checks passed.");
}

main().catch((err) => {
  console.error("FAILED:", err);
  process.exit(1);
});

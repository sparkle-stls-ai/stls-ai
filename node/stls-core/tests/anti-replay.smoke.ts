/**
 * anti-replay.smoke.ts
 * ----------------------
 * Node mirror of python/stls-core/tests/test_stls_core_anti_replay.py
 * and test_stls_core_anti_replay_redis.py (issue #100).
 *
 * Requires a reachable Redis for the Redis-backed checks (TEST_REDIS_URL,
 * default redis://localhost:6399 — same convention as session.smoke.ts).
 *
 * Coverage:
 *   AR01 — first (sessionId, iv) is accepted
 *   AR02 — exact replay of the same (sessionId, iv) is rejected
 *   AR03 — different iv, same sessionId, is accepted
 *   AR04 — same iv, different sessionId, is accepted (scoped per session)
 *   AR05 — entry expires after windowSeconds
 *   AR06 — constructor rejects a non-positive windowSeconds
 *   AR07 — LRU eviction once at maxSize
 *   AR08 (Redis) — first (sessionId, iv) is accepted
 *   AR09 (Redis) — exact replay is rejected
 *   AR10 (Redis) — two independent instances (replicas) share state
 *   AR11 (Redis) — constructor rejects a non-positive windowSeconds
 */

import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { InMemoryAntiReplayWindow } from "../src/anti-replay.js";
import { RedisAntiReplayWindow } from "../src/anti-replay-redis.js";

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// AR01 / AR02
{
  const window = new InMemoryAntiReplayWindow({ windowSeconds: 60 });
  const iv = randomBytes(12);
  assert.equal(await window.checkAndMark("sid-1", iv), true);
  assert.equal(await window.checkAndMark("sid-1", iv), false);
  console.log("OK: AR01/AR02 first accepted, exact replay rejected (InMemory)");
}

// AR03
{
  const window = new InMemoryAntiReplayWindow({ windowSeconds: 60 });
  assert.equal(await window.checkAndMark("sid-1", randomBytes(12)), true);
  assert.equal(await window.checkAndMark("sid-1", randomBytes(12)), true);
  console.log("OK: AR03 different iv, same session, accepted (InMemory)");
}

// AR04
{
  const window = new InMemoryAntiReplayWindow({ windowSeconds: 60 });
  const iv = randomBytes(12);
  assert.equal(await window.checkAndMark("sid-1", iv), true);
  assert.equal(await window.checkAndMark("sid-2", iv), true);
  console.log("OK: AR04 same iv, different session, accepted (InMemory)");
}

// AR05
{
  const window = new InMemoryAntiReplayWindow({ windowSeconds: 1 });
  const iv = randomBytes(12);
  assert.equal(await window.checkAndMark("sid-1", iv), true);
  await sleep(1100);
  assert.equal(await window.checkAndMark("sid-1", iv), true);
  console.log("OK: AR05 entry expires after windowSeconds (InMemory)");
}

// AR06
{
  assert.throws(() => new InMemoryAntiReplayWindow({ windowSeconds: 0 }));
  assert.throws(() => new InMemoryAntiReplayWindow({ windowSeconds: -5 }));
  console.log("OK: AR06 constructor rejects non-positive windowSeconds (InMemory)");
}

// AR07
{
  const window = new InMemoryAntiReplayWindow({ windowSeconds: 60, maxSize: 2 });
  await window.checkAndMark("sid-1", Buffer.from("iv1"));
  await window.checkAndMark("sid-2", Buffer.from("iv2"));
  await window.checkAndMark("sid-3", Buffer.from("iv3")); // evicts sid-1:iv1
  assert.equal(window.size(), 2);
  // sid-1:iv1 was evicted — it's treated as never-seen again.
  assert.equal(await window.checkAndMark("sid-1", Buffer.from("iv1")), true);
  console.log("OK: AR07 LRU eviction once at maxSize (InMemory)");
}

// Redis-backed checks
const redisUrl = process.env.TEST_REDIS_URL ?? "redis://localhost:6399";

{
  const w1 = await RedisAntiReplayWindow.connect({ url: redisUrl, prefix: "test:ar:1", windowSeconds: 60 });
  try {
    const iv = randomBytes(12);
    assert.equal(await w1.checkAndMark("sid-1", iv), true);
    console.log("OK: AR08 first (sessionId, iv) accepted (Redis)");

    assert.equal(await w1.checkAndMark("sid-1", iv), false);
    console.log("OK: AR09 exact replay rejected (Redis)");
  } finally {
    await w1.close();
  }
}

{
  const prefix = "test:ar:replica";
  const replicaA = await RedisAntiReplayWindow.connect({ url: redisUrl, prefix, windowSeconds: 60 });
  const replicaB = await RedisAntiReplayWindow.connect({ url: redisUrl, prefix, windowSeconds: 60 });
  try {
    const iv = randomBytes(12);
    assert.equal(await replicaA.checkAndMark("sid-shared", iv), true);
    // replicaB sees the same key replicaA just marked — simulates a
    // replay landing on a different server replica.
    assert.equal(await replicaB.checkAndMark("sid-shared", iv), false);
    console.log("OK: AR10 two independent instances (replicas) share state (Redis)");
  } finally {
    await replicaA.close();
    await replicaB.close();
  }
}

{
  await assert.rejects(() => RedisAntiReplayWindow.connect({ url: redisUrl, windowSeconds: 0 }));
  console.log("OK: AR11 constructor rejects non-positive windowSeconds (Redis)");
}

console.log("ALL ANTI-REPLAY SMOKE CHECKS PASSED");

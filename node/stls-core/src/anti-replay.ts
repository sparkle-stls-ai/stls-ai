/**
 * anti-replay.ts
 * ---------------
 * Anti-replay window for post-handshake STLS traffic (issue #100):
 * rejects an encrypted envelope whose IV has already been seen, within a
 * bounded time window, for the same sessionId.
 *
 * Design note — why the IV, not a new sequence-number field:
 *   The originally discussed design added a monotonically increasing
 *   sequence number per session+direction, bound into the AAD. That
 *   would need a NEW envelope field (a wire-format change) and, more
 *   seriously, a counter some single authority increments atomically —
 *   but a StlsTransport can be reconstituted from shared derived keys on
 *   more than one server replica (issue #20's whole point), and two
 *   replicas independently incrementing their own local counter could
 *   both assign the same seq to two distinct, legitimate messages,
 *   rejecting one as a false-positive replay.
 *
 *   Every encrypt() call already generates a fresh, 96-bit random IV —
 *   required for AES-GCM's own security (reusing an IV under the same
 *   key is already catastrophic regardless of replay concerns), so it
 *   is already, in effect, a per-message nonce. Tracking "have I seen
 *   this (sessionId, iv) pair before" needs no new field, no counter,
 *   and no cross-replica coordination for GENERATING values — only for
 *   checking them, which is exactly what the shared Redis backend below
 *   already does atomically in one round trip (SET NX EX).
 *
 * Deliberately NOT wired into StlsTransport.decrypt()/decryptJson()
 * itself: those stay synchronous and protocol-agnostic. The check is
 * meaningful only to the specific callers that terminate a session
 * (stls-mcp's middleware) — they call checkAndMark() themselves, AFTER
 * decrypt has already confirmed the envelope is cryptographically
 * authentic, exactly where PendingChallengeCache's own check already
 * lives in that same request path.
 *
 * Environment variables:
 *   STLS_ANTI_REPLAY_BACKEND           memory (default) | redis
 *   STLS_ANTI_REPLAY_WINDOW_SECONDS    how long a seen IV is remembered
 *                                      (default 300)
 *   STLS_ANTI_REPLAY_REDIS_URL         redis://localhost:6379
 *   STLS_ANTI_REPLAY_REDIS_NAMESPACE   stls:ar  (Redis key prefix)
 *   STLS_ANTI_REPLAY_CACHE_MAX         in-memory backend only — LRU bound
 *                                      on tracked (sessionId, iv) pairs
 *                                      (default 100000; this tracks every
 *                                      message, not every session, so it
 *                                      needs a much higher ceiling than
 *                                      SessionCache/PendingChallengeCache).
 *                                      Evicting an entry before its TTL
 *                                      expires (cache full under load) logs
 *                                      a throttled warning: the effective
 *                                      replay-protection window is shrinking
 *                                      below STLS_ANTI_REPLAY_WINDOW_SECONDS.
 *                                      Raise this, or switch to the redis
 *                                      backend (no artificial cap), if seen.
 *
 * Port of python/stls-core/src/stls_core/stls_core_anti_replay.py.
 */

import {
  ENV_ANTI_REPLAY_BACKEND,
  ENV_ANTI_REPLAY_WINDOW_SECONDS,
} from "./constants.js";

export interface AntiReplayWindow {
  /**
   * Atomically checks whether (sessionId, iv) has been seen before
   * within the configured window, and marks it as seen if not.
   *
   * Returns true if not seen before (now marked seen; caller should
   * proceed), false if already seen (replay detected; caller should
   * reject).
   */
  checkAndMark(sessionId: string, iv: Buffer): Promise<boolean>;
}

interface InMemoryEntry {
  expiryMs: number;
}

/**
 * (sessionId, iv) -> expiry timestamp, LRU-bounded, single process. Does
 * not survive a process restart nor a multi-replica scale-out — for
 * multi-replica servers use RedisAntiReplayWindow.
 */
/** Minimum gap between "evicted before expiry" warnings, so sustained
 * capacity pressure logs one periodic signal instead of one line per
 * evicted message. */
const EARLY_EVICTION_WARN_THROTTLE_MS = 10_000;

export class InMemoryAntiReplayWindow implements AntiReplayWindow {
  private readonly windowMs: number;
  private readonly maxSize: number;
  private readonly store = new Map<string, InMemoryEntry>();
  private lastEarlyEvictionWarnMs = 0;

  constructor(options: { windowSeconds?: number; maxSize?: number } = {}) {
    const windowSeconds =
      options.windowSeconds ?? Number(process.env[ENV_ANTI_REPLAY_WINDOW_SECONDS] ?? "300");
    if (!Number.isInteger(windowSeconds) || windowSeconds <= 0) {
      throw new Error(`InMemoryAntiReplayWindow windowSeconds must be a positive integer, got ${windowSeconds}`);
    }
    const maxSize = options.maxSize ?? Number(process.env.STLS_ANTI_REPLAY_CACHE_MAX ?? "100000");
    if (!Number.isInteger(maxSize) || maxSize <= 0) {
      throw new Error(`InMemoryAntiReplayWindow maxSize must be a positive integer, got ${maxSize}`);
    }
    this.windowMs = windowSeconds * 1000;
    this.maxSize = maxSize;
  }

  private key(sessionId: string, iv: Buffer): string {
    return `${sessionId}:${iv.toString("hex")}`;
  }

  async checkAndMark(sessionId: string, iv: Buffer): Promise<boolean> {
    const key = this.key(sessionId, iv);
    const now = Date.now();
    const existing = this.store.get(key);
    if (existing !== undefined && now < existing.expiryMs) {
      // eslint-disable-next-line no-console
      console.warn(`InMemoryAntiReplayWindow: replay detected for sessionId=${sessionId}`);
      return false;
    }

    this.store.delete(key);
    while (this.store.size >= this.maxSize) {
      const oldestEntry = this.store.entries().next().value;
      if (oldestEntry === undefined) break;
      const [oldestKey, oldest] = oldestEntry;
      if (oldest.expiryMs > now && now - this.lastEarlyEvictionWarnMs >= EARLY_EVICTION_WARN_THROTTLE_MS) {
        // eslint-disable-next-line no-console
        console.warn(
          `InMemoryAntiReplayWindow: evicting a not-yet-expired entry because STLS_ANTI_REPLAY_CACHE_MAX (${this.maxSize}) was reached — the effective replay-protection window is shrinking below STLS_ANTI_REPLAY_WINDOW_SECONDS under this load; increase STLS_ANTI_REPLAY_CACHE_MAX or switch STLS_ANTI_REPLAY_BACKEND=redis`,
        );
        this.lastEarlyEvictionWarnMs = now;
      }
      this.store.delete(oldestKey);
    }
    this.store.set(key, { expiryMs: now + this.windowMs });
    return true;
  }

  size(): number {
    return this.store.size;
  }
}

export { RedisAntiReplayWindow } from "./anti-replay-redis.js";

export class AntiReplayWindowFactory {
  /**
   * Builds the AntiReplayWindow backend based on STLS_ANTI_REPLAY_BACKEND.
   * Async (the Redis backend must connect before use) — same pattern as
   * SessionCacheFactory.build()/PendingChallengeCacheFactory.build().
   */
  static async build(options: { windowSeconds?: number } = {}): Promise<AntiReplayWindow> {
    const backend = (process.env[ENV_ANTI_REPLAY_BACKEND] ?? "memory").trim().toLowerCase();
    const windowSeconds =
      options.windowSeconds ?? Number(process.env[ENV_ANTI_REPLAY_WINDOW_SECONDS] ?? "300");

    if (backend === "redis") {
      const { RedisAntiReplayWindow } = await import("./anti-replay-redis.js");
      const url = process.env.STLS_ANTI_REPLAY_REDIS_URL ?? "redis://localhost:6379";
      const prefix = process.env.STLS_ANTI_REPLAY_REDIS_NAMESPACE ?? "stls:ar";
      return RedisAntiReplayWindow.connect({ url, prefix, windowSeconds });
    }

    if (backend === "memory") {
      return new InMemoryAntiReplayWindow({ windowSeconds });
    }

    throw new Error(
      `STLS_ANTI_REPLAY_BACKEND='${backend}' not recognized. Supported values: 'memory' (default), 'redis'.`,
    );
  }
}

/**
 * identity-challenge-cache.ts
 * ----------------------------
 * Port of python/stls-core/src/stls_core/stls_core_identity_challenge_cache.py.
 *
 * Contents (issue #105 added the base interface and the factory; this
 * file used to export only the concrete in-memory class as
 * PendingChallengeCache):
 *   - PendingChallengeCacheBase    : common interface, sync-or-async
 *                                    (see below for why)
 *   - PendingChallengeCache        : in-process LRU (default) — the
 *                                    original class, unchanged
 *   - PendingChallengeCacheFactory : selects the backend from
 *                                    IDENTITY_CHALLENGE_CACHE_BACKEND
 *   - RedisPendingChallengeCache lives in identity-challenge-cache-redis.ts
 *     (separate file, same split as session.ts/session-redis.ts) and is
 *     re-exported from here.
 *
 * Why PendingChallengeCacheBase's methods return `T | Promise<T>`
 * instead of only `Promise<T>` (unlike session.ts's fully-async
 * SessionCache): PendingChallengeCache (in-memory) stays synchronous on
 * purpose — it has real synchronous callers/tests already in this
 * codebase, and making it async would buy nothing (no Redis client
 * involved). RedisPendingChallengeCache is necessarily async (node-redis
 * has no synchronous mode). `await` on a plain, non-Promise value
 * resolves it immediately on the next microtask — so a caller that
 * always does `await cache.pop(id)` works correctly against either
 * backend without needing to know which one it has. See auth.ts's
 * checkIdentity() for that caller.
 *
 * PendingChallengeCache — bounded, atomic-pop pending-challenge store
 * for stls-mcp's wrapWithAuth() identity-presentation gate (issue
 * #103). Factored out of a plain `Map<string, {challenge, mintedAt}>`
 * that used to live inline in auth.ts, to fix two related gaps:
 *
 * 1. TOCTOU race on challenge consumption: a plain `.get()` read
 *    followed much later by a conditional `.delete()` (only on
 *    verification success) let two concurrent requests for the same
 *    sessionId both read the still-cached challenge before either
 *    removed it, so both could independently pass verification
 *    against the same signed presentation. `pop()` here IS the read —
 *    there is no separate `get()` a caller could misuse to
 *    reintroduce the race, by construction.
 *
 * 2. Unbounded growth: a session that triggered a challenge and never
 *    completed it used to live in the map forever (only ever removed
 *    on success). `issue()` AND `restoreIfAbsent()` now both evict the
 *    oldest pending challenge, LRU-style, before ever growing past
 *    STLS_IDENTITY_CHALLENGE_CACHE_MAX entries — same bounding
 *    strategy InMemorySessionCache already uses for sessions
 *    (session.ts). Both insertion paths share one `makeRoom()` so the
 *    bound holds no matter which one grows the cache — an earlier
 *    version only enforced it in `issue()`, letting `restoreIfAbsent()`
 *    push the cache past the configured max (found via external
 *    review, confirmed by code inspection).
 *
 * maxSize (explicit or via STLS_IDENTITY_CHALLENGE_CACHE_MAX) must be
 * a positive integer — rejected otherwise at construction, rather
 * than silently misbehaving later (an earlier version let a
 * non-numeric env value become NaN, which compares false to
 * `>=` forever, silently disabling the bound entirely).
 *
 * Multi-replica sharing (issue #105): RedisPendingChallengeCache
 * (identity-challenge-cache-redis.ts) closes the gap this file's
 * previous version left open — if the server runs multiple replicas
 * behind a load balancer without sticky sessions, a challenge minted by
 * replica A used to be invisible to replica B handling the client's
 * retry (this in-memory Map never left the process that minted it).
 * This PendingChallengeCache class itself is unaffected — it remains
 * exactly what it was, a single-process structure; PendingChallengeCacheFactory
 * picks it for IDENTITY_CHALLENGE_CACHE_BACKEND=memory (the default) and
 * RedisPendingChallengeCache for =redis.
 */

export interface PendingChallenge {
  challenge: string;
  mintedAt: number;
}

/**
 * Common interface for the pending identity-presentation challenge
 * store — see the module docstring above for why methods return
 * `T | Promise<T>` rather than only `Promise<T>`.
 */
export interface PendingChallengeCacheBase {
  issue(sessionId: string, challenge: string, mintedAt: number): void | Promise<void>;
  pop(sessionId: string): PendingChallenge | undefined | Promise<PendingChallenge | undefined>;
  restoreIfAbsent(sessionId: string, entry: PendingChallenge): void | Promise<void>;
}

export class PendingChallengeCache implements PendingChallengeCacheBase {
  private readonly maxSize: number;
  // Map iteration order is insertion order; every issue() does a
  // delete-then-set on an existing key so it always lands last — the
  // first key in iteration order is always the oldest pending entry.
  private readonly store = new Map<string, PendingChallenge>();

  constructor(maxSize?: number) {
    let resolved: number;
    let source: string;
    if (maxSize === undefined) {
      const raw = process.env.STLS_IDENTITY_CHALLENGE_CACHE_MAX ?? "4096";
      resolved = Number(raw);
      source = `STLS_IDENTITY_CHALLENGE_CACHE_MAX=${JSON.stringify(raw)}`;
    } else {
      resolved = maxSize;
      source = `maxSize=${JSON.stringify(maxSize)}`;
    }
    if (!Number.isInteger(resolved) || resolved <= 0) {
      throw new Error(`PendingChallengeCache: ${source} must resolve to a positive integer`);
    }
    this.maxSize = resolved;
  }

  /**
   * Evicts the oldest pending entry(ies), LRU-style, until the cache
   * is under capacity — shared by issue() and restoreIfAbsent() so
   * the bound holds regardless of which one grows the cache.
   */
  private makeRoom(): void {
    while (this.store.size >= this.maxSize) {
      const oldestId = this.store.keys().next().value;
      if (oldestId === undefined) {
        break; // can't happen once maxSize>=1 is enforced, but stay defensive
      }
      this.store.delete(oldestId);
      console.log(
        `stls-core: PendingChallengeCache evicted oldest pending challenge for sessionId=${oldestId} (max=${this.maxSize})`,
      );
    }
  }

  /**
   * Mints/overwrites the pending challenge for sessionId. Evicts the
   * oldest pending entry first (LRU) if already at capacity.
   */
  issue(sessionId: string, challenge: string, mintedAt: number): void {
    this.store.delete(sessionId);
    this.makeRoom();
    this.store.set(sessionId, { challenge, mintedAt });
  }

  /**
   * Atomically removes and returns the pending challenge for
   * sessionId, or undefined if there isn't one. The read and the
   * removal are the SAME operation — nothing can observe the entry
   * between "it's there" and "it's gone" (issue #103).
   */
  pop(sessionId: string): PendingChallenge | undefined {
    const entry = this.store.get(sessionId);
    if (entry === undefined) {
      return undefined;
    }
    this.store.delete(sessionId);
    return entry;
  }

  /**
   * Puts a popped entry back, but only if nothing has claimed
   * sessionId since. Used when verification itself errored (a service
   * outage, not a client rejection) so a transient identityVerifier
   * failure doesn't force an otherwise-innocent client to re-mint and
   * re-sign a brand new challenge. Still bound-respecting: may evict a
   * DIFFERENT, older entry to make room for this restore.
   */
  restoreIfAbsent(sessionId: string, entry: PendingChallenge): void {
    if (this.store.has(sessionId)) {
      return;
    }
    this.makeRoom();
    this.store.set(sessionId, entry);
  }

  get size(): number {
    return this.store.size;
  }
}

export { RedisPendingChallengeCache } from "./identity-challenge-cache-redis.js";

/**
 * Builds the pending-challenge-cache backend based on
 * IDENTITY_CHALLENGE_CACHE_BACKEND (issue #105). Mirrors
 * python's PendingChallengeCacheFactory and session.ts's
 * SessionCacheFactory.
 *
 * Environment variables (Redis backend only):
 *   IDENTITY_CHALLENGE_CACHE_BACKEND          memory (default) | redis
 *   IDENTITY_CHALLENGE_CACHE_REDIS_URL        redis://localhost:6379
 *   IDENTITY_CHALLENGE_CACHE_REDIS_NAMESPACE  stls:pc
 */
export class PendingChallengeCacheFactory {
  /**
   * @param ttlSeconds Redis backend only — how long a minted challenge
   *                   stays valid. Callers should pass their own
   *                   freshness-check constant explicitly (e.g.
   *                   stls-mcp's IDENTITY_CHALLENGE_TTL_MS / 1000)
   *                   rather than relying on the default, so the two
   *                   never drift apart.
   * @param maxSize    In-memory backend only — forwarded to
   *                   PendingChallengeCache (defaults to
   *                   STLS_IDENTITY_CHALLENGE_CACHE_MAX as before).
   */
  static async build(options: { ttlSeconds?: number; maxSize?: number } = {}): Promise<PendingChallengeCacheBase> {
    const backend = (process.env.IDENTITY_CHALLENGE_CACHE_BACKEND ?? "memory").trim().toLowerCase();

    if (backend === "redis") {
      const { RedisPendingChallengeCache } = await import("./identity-challenge-cache-redis.js");
      return RedisPendingChallengeCache.connect({
        url: process.env.IDENTITY_CHALLENGE_CACHE_REDIS_URL,
        prefix: process.env.IDENTITY_CHALLENGE_CACHE_REDIS_NAMESPACE,
        ttlSeconds: options.ttlSeconds,
      });
    }

    if (backend === "memory") {
      return new PendingChallengeCache(options.maxSize);
    }

    throw new Error(
      `IDENTITY_CHALLENGE_CACHE_BACKEND='${backend}' not recognized. Supported values: 'memory' (default), 'redis'.`,
    );
  }
}

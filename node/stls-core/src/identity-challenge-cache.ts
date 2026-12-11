/**
 * identity-challenge-cache.ts
 * ----------------------------
 * Port of python/stls-core/src/stls_core/stls_core_identity_challenge_cache.py.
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
 * Multi-replica sharing (Redis-backed) is a separate, bigger lift —
 * out of scope here by design (see issue #105): this stays a single-
 * process, in-memory structure, same posture as before this existed.
 */

export interface PendingChallenge {
  challenge: string;
  mintedAt: number;
}

export class PendingChallengeCache {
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

/**
 * status-cache.ts
 * ----------------
 * 1:1 port of python/stls-identity/src/stls_identity/stls_id_status_cache.py.
 *
 * Issue #84: fetchRemoteCredentialStatus() (status.ts) does a live HTTP
 * fetch on every single call — no cache, no TTL. A single delegation-
 * pair presentation already triggers 3 resolver calls per incoming
 * request (RequestPresentationVerifier.verifyRequest(), request-
 * verifier.ts). This module adds an opt-in caching layer in front of
 * ANY StatusResolver, following the same `*_CACHE_BACKEND` convention
 * already used elsewhere in this package (IdentityCredentialCacheFactory,
 * OperationalCredentialCacheFactory, credential-cache.ts) and in
 * stls-core (SessionCacheFactory).
 *
 * TTL vs MRI_SECONDS (fail-closed ceiling, status.ts/verifier.ts): a
 * cached entry must never be allowed to outlive MRI_SECONDS=300, or
 * caching would silently widen the already-accepted staleness window
 * instead of just avoiding a redundant fetch within it. Enforced by
 * clamping the TTL, never by throwing — a misconfigured deployment
 * should still work, just not get the exact TTL it configured.
 *
 * Active eviction on revoke (decided 2026-12-13, closing issue #84's
 * open design decision #2, 1:1 with the Python port): IdentityManager.
 * revoke()/DelegationManager.revoke() accept an optional statusCache
 * and evict the matching entry immediately after flipping the bit,
 * rather than waiting out the TTL. Honest limit: this only helps a
 * verifier that shares the SAME cache instance/backend as the revoking
 * issuer (same process with the memory backend — see the singleton
 * note on StatusCacheFactory below — or a shared Redis with the redis
 * backend).
 */

import { createClient, type RedisClientType } from "redis";
import { MRI_SECONDS } from "./status.js";
import type { VerifiableCredential } from "./models.js";
import type { StatusResolver } from "./request-verifier.js";

export const DEFAULT_STATUS_CACHE_TTL_SECONDS = 60;

/**
 * Shared by CachedStatusResolver (keyed off the credential being
 * verified) and IdentityManager.revoke()/DelegationManager.revoke()
 * (keyed off the credential being revoked) — same pair, same key, so
 * an eviction always lands on exactly the entry a later lookup would
 * have produced.
 */
export function statusCacheKey(statusListUrl: string, index: number): string {
  return `${statusListUrl}#${index}`;
}

/**
 * Never let a configured/explicit TTL reach or exceed MRI_SECONDS —
 * see module comment. Clamps rather than throws: a misconfigured
 * deployment still works correctly, just with less caching benefit
 * than it asked for.
 */
function clampTtl(ttlSeconds: number): number {
  if (ttlSeconds >= MRI_SECONDS) {
    console.warn(
      `status cache TTL ${ttlSeconds}s >= MRI_SECONDS (${MRI_SECONDS}s) — clamping to ` +
        `${MRI_SECONDS - 1}s to avoid widening the existing revocation-freshness guarantee.`,
    );
    return MRI_SECONDS - 1;
  }
  if (ttlSeconds <= 0) {
    return 0;
  }
  return ttlSeconds;
}

export interface StatusCacheEntry {
  fetchTime: Date;
  isRevoked: boolean;
}

/** Interface for caching one (statusListUrl, index) entry's already-fetched (fetchTime, isRevoked) result. */
export interface StatusCacheBase {
  /** Returns the cached entry, or null if absent/expired. */
  get(key: string): Promise<StatusCacheEntry | null>;
  /** Caches the result for ttlSeconds. A ttlSeconds <= 0 is a no-op — nothing safe to cache with no lifetime. */
  put(key: string, entry: StatusCacheEntry, ttlSeconds: number): Promise<void>;
  /**
   * Removes whatever is cached for key, if anything — called by
   * IdentityManager.revoke()/DelegationManager.revoke() right after
   * flipping the status-list bit, so a later verification doesn't keep
   * reading a pre-revocation cache hit for up to TTL seconds. A no-op
   * if nothing was cached.
   */
  evict(key: string): Promise<void>;
}

/**
 * Dev/single-instance default. Does not survive a process restart nor
 * a multi-replica scale-out — same caveat as every other InMemory*
 * store in this package. Uses Date.now() for expiry, same choice as
 * InMemoryIdentityCredentialCache (credential-cache.ts).
 */
export class InMemoryStatusCache implements StatusCacheBase {
  private readonly store = new Map<string, { entry: StatusCacheEntry; expiresAt: number }>();

  async get(key: string): Promise<StatusCacheEntry | null> {
    const hit = this.store.get(key);
    if (hit === undefined) {
      return null;
    }
    if (Date.now() > hit.expiresAt) {
      this.store.delete(key);
      return null;
    }
    return hit.entry;
  }

  async put(key: string, entry: StatusCacheEntry, ttlSeconds: number): Promise<void> {
    if (ttlSeconds <= 0) {
      return;
    }
    this.store.set(key, { entry, expiresAt: Date.now() + ttlSeconds * 1000 });
  }

  async evict(key: string): Promise<void> {
    this.store.delete(key);
  }
}

/**
 * Persistent, shared across replicas of the same deployment — same
 * convention as RedisIdentityCredentialCache (credential-cache.ts).
 */
export class RedisStatusCache implements StatusCacheBase {
  private client: RedisClientType | null = null;
  private readonly url: string;
  private readonly namespace: string;

  constructor(options: { url?: string; namespace?: string } = {}) {
    this.url = options.url ?? "redis://localhost:6379";
    this.namespace = options.namespace ?? "stls:identity:statuscache";
  }

  private key(key: string): string {
    return `${this.namespace}:${key}`;
  }

  private async ensureConnected(): Promise<RedisClientType> {
    if (this.client === null) {
      const client: RedisClientType = createClient({ url: this.url });
      await client.connect();
      this.client = client;
    }
    return this.client;
  }

  async get(key: string): Promise<StatusCacheEntry | null> {
    const client = await this.ensureConnected();
    const raw = await client.get(this.key(key));
    if (raw === null) {
      return null;
    }
    const data = JSON.parse(raw) as { fetchTime: string; isRevoked: boolean };
    return { fetchTime: new Date(data.fetchTime), isRevoked: data.isRevoked };
  }

  async put(key: string, entry: StatusCacheEntry, ttlSeconds: number): Promise<void> {
    if (ttlSeconds <= 0) {
      return;
    }
    const client = await this.ensureConnected();
    const payload = JSON.stringify({ fetchTime: entry.fetchTime.toISOString(), isRevoked: entry.isRevoked });
    await client.set(this.key(key), payload, { EX: ttlSeconds });
  }

  async evict(key: string): Promise<void> {
    const client = await this.ensureConnected();
    await client.del(this.key(key));
  }

  async close(): Promise<void> {
    if (this.client !== null) {
      await this.client.quit();
      this.client = null;
    }
  }
}

export class StatusCacheFactory {
  /**
   * Mirrors IdentityCredentialCacheFactory.build() (credential-cache.ts)
   * — INCLUDING its memory-backend singleton (same issue #90 reasoning):
   * active eviction-on-revoke (see module comment) only works in-
   * process if IdentityManager.revoke() and the CachedStatusResolver
   * it's evicting from share the SAME InMemoryStatusCache instance.
   * Without this singleton, every fresh build() call under the memory
   * backend would hand back an empty store, silently breaking eviction
   * for exactly the same reason that issue called out for the
   * credential caches. The redis backend already behaves this way for
   * free (every build() call reaches the same external Redis).
   */
  private static memorySingleton: InMemoryStatusCache | null = null;

  static build(): StatusCacheBase {
    const backend = (process.env.STATUS_CACHE_BACKEND ?? "memory").trim().toLowerCase();

    if (backend === "redis") {
      // STATUS_LIST_REDIS_URL fallback: existing deployments already
      // point every identity-adjacent cache at the same Redis, no
      // second URL needed just to repeat the same value.
      const url =
        process.env.STATUS_CACHE_REDIS_URL ?? process.env.STATUS_LIST_REDIS_URL ?? "redis://localhost:6379";
      const namespace = process.env.STATUS_CACHE_REDIS_NAMESPACE ?? "stls:identity:statuscache";
      return new RedisStatusCache({ url, namespace });
    }

    if (backend === "memory") {
      if (StatusCacheFactory.memorySingleton === null) {
        StatusCacheFactory.memorySingleton = new InMemoryStatusCache();
      }
      return StatusCacheFactory.memorySingleton;
    }

    throw new Error(`STATUS_CACHE_BACKEND='${backend}' not recognized. Supported values: 'memory' (default), 'redis'.`);
  }

  /**
   * Test-only: drops the shared in-memory store so unrelated test
   * cases don't leak cached revocation state into one another — see
   * IdentityCredentialCacheFactory.resetMemorySingleton().
   */
  static resetMemorySingleton(): void {
    StatusCacheFactory.memorySingleton = null;
  }
}

/**
 * Wraps any StatusResolver (request-verifier.ts) with the cache above
 * — itself matches the StatusResolver shape
 * `(credential) => Promise<{ fetchTime, isRevoked }>`, so it can be
 * passed anywhere a plain resolver is expected, including
 * RequestPresentationVerifier's constructor.
 *
 * Caches per (statusListUrl, index), not per-credential-id: every
 * credential whose issuer published that entry shares one cache slot,
 * same granularity revocation itself operates at.
 */
export class CachedStatusResolver {
  private readonly resolver: StatusResolver;
  private readonly cache: StatusCacheBase;
  private readonly ttlSeconds: number;

  constructor(
    resolver: StatusResolver,
    options: { cache?: StatusCacheBase; ttlSeconds?: number } = {},
  ) {
    this.resolver = resolver;
    this.cache = options.cache ?? StatusCacheFactory.build();
    const configuredTtl =
      options.ttlSeconds ?? Number(process.env.STATUS_CACHE_TTL ?? DEFAULT_STATUS_CACHE_TTL_SECONDS);
    this.ttlSeconds = clampTtl(configuredTtl);
  }

  async call(credential: VerifiableCredential): Promise<StatusCacheEntry> {
    const key = statusCacheKey(credential.credentialStatus.statusListCredential, credential.credentialStatus.statusListIndex);
    const cached = await this.cache.get(key);
    if (cached !== null) {
      return cached;
    }

    const result = await this.resolver(credential);
    await this.cache.put(key, result, this.ttlSeconds);
    return result;
  }

  /**
   * Convenience wrapper around the underlying cache's evict(), for a
   * caller that only has the (statusListUrl, index) pair, not a full
   * credential object (e.g. IdentityManager.revoke()).
   */
  async evict(statusListUrl: string, index: number): Promise<void> {
    await this.cache.evict(statusCacheKey(statusListUrl, index));
  }
}

/**
 * identity-challenge-cache-redis.ts
 * -----------------------------------
 * RedisPendingChallengeCache — Redis backend for the pending
 * identity-presentation challenge store, for multi-replica server
 * deployments (issue #105). Port of
 * python/stls-core/src/stls_core/stls_core_identity_challenge_cache.py's
 * RedisPendingChallengeCache. Same split as session.ts/session-redis.ts.
 *
 * Problem this closes: if the server runs multiple replicas behind a
 * load balancer without sticky sessions, a challenge minted by replica A
 * (PendingChallengeCache's in-memory Map) was invisible to replica B
 * handling the client's retry — the retry would fail, re-challenge, and
 * potentially loop. This class moves the same
 * issue()/pop()/restoreIfAbsent() contract onto a shared Redis key per
 * sessionId, so any replica can see a challenge minted by another.
 *
 * mintedAt convention: milliseconds since the epoch (Date.now()), same
 * as auth.ts already uses — unlike python's time.monotonic()-turned-
 * time.time() fix for the same issue, Node's caller never needed a
 * clock change, since Date.now() was already a wall clock comparable
 * across processes.
 *
 * Redis layout:
 *   {prefix}:{sessionId}  ->  JSON string, optionally AES-256-GCM-sealed
 *                             as a whole (see atrest.ts) — same opt-in
 *                             posture as RedisSessionCache/
 *                             RedisArqitKeyStore, domain-separated via
 *                             HKDF so one KEK safely serves all of them.
 *                             TTL = ttlSeconds, set on issue() — an
 *                             unanswered challenge simply expires on its
 *                             own, no separate eviction pass needed
 *                             (unlike PendingChallengeCache's LRU bound).
 *
 *   JSON: { "challenge": "<string>", "mintedAt": <number, ms epoch> }
 *
 * pop() uses GETDEL: the read and the removal are one atomic
 * server-side operation, so two concurrent requests for the same
 * sessionId — even landing on different replicas — can never both
 * observe the same cached challenge (issue #103's guarantee, now also
 * holding across replicas).
 *
 * restoreIfAbsent() uses SET with condition "NX" so it never clobbers a
 * challenge a concurrent request already issued for the same sessionId
 * (mirrors PendingChallengeCache's `if (this.store.has(sessionId)) return`).
 * Unlike the in-memory backend, it must also decide its own TTL:
 * entry.mintedAt lets it compute how much of the original window is
 * left and restore with exactly that remaining TTL — not a fresh
 * ttlSeconds, which would let a slow verifier outage silently extend a
 * challenge's life every time it's hit. If the window has already
 * elapsed, it does not restore at all (same outcome as the in-memory
 * backend: the entry is gone, the next pop() finds nothing, the caller
 * re-mints).
 */

import { createClient, type RedisClientType } from "redis";
import { AtRestCipher } from "./atrest.js";
import type { PendingChallenge, PendingChallengeCacheBase } from "./identity-challenge-cache.js";

interface RedisPendingChallengePayload {
  challenge: string;
  mintedAt: number;
}

export class RedisPendingChallengeCache implements PendingChallengeCacheBase {
  private constructor(
    private readonly client: RedisClientType,
    private readonly prefix: string,
    private readonly ttlSeconds: number,
    private readonly cipher?: AtRestCipher,
  ) {}

  static async connect(options: {
    url?: string;
    prefix?: string;
    ttlSeconds?: number;
  } = {}): Promise<RedisPendingChallengeCache> {
    // Validated before ever opening a connection, so a bad ttlSeconds
    // fails fast without leaking a live Redis client.
    if (options.ttlSeconds !== undefined && (!Number.isInteger(options.ttlSeconds) || options.ttlSeconds <= 0)) {
      throw new Error(`RedisPendingChallengeCache: ttlSeconds must be a positive integer, got ${options.ttlSeconds}`);
    }

    const client: RedisClientType = createClient({
      url: options.url ?? "redis://localhost:6379",
    });
    await client.connect();

    const cipher = AtRestCipher.fromEnv("stls-core/identity-challenge-cache");
    if (cipher === undefined) {
      console.warn(
        "RedisPendingChallengeCache: STLS_CORE_ATREST_KEY is not set — pending-challenge " +
          "entries are stored in plaintext (see issue #20).",
      );
    }

    return new RedisPendingChallengeCache(
      client,
      options.prefix ?? "stls:pc",
      options.ttlSeconds ?? 120,
      cipher,
    );
  }

  /** Closes the Redis connection. Call on process shutdown. */
  async close(): Promise<void> {
    await this.client.quit();
  }

  private key(sessionId: string): string {
    return `${this.prefix}:${sessionId}`;
  }

  private serialize(challenge: string, mintedAt: number): string {
    const payload: RedisPendingChallengePayload = { challenge, mintedAt };
    const plaintext = Buffer.from(JSON.stringify(payload), "utf-8");
    return this.cipher !== undefined
      ? this.cipher.seal(plaintext).toString("base64")
      : plaintext.toString("utf-8");
  }

  private deserialize(raw: string): PendingChallenge | undefined {
    try {
      const plaintext = this.cipher !== undefined
        ? this.cipher.open(Buffer.from(raw, "base64"))
        : Buffer.from(raw, "utf-8");
      const data = JSON.parse(plaintext.toString("utf-8")) as RedisPendingChallengePayload;
      return { challenge: data.challenge, mintedAt: data.mintedAt };
    } catch {
      return undefined;
    }
  }

  async issue(sessionId: string, challenge: string, mintedAt: number): Promise<void> {
    const value = this.serialize(challenge, mintedAt);
    await this.client.set(this.key(sessionId), value, {
      expiration: { type: "EX", value: this.ttlSeconds },
    });
  }

  async pop(sessionId: string): Promise<PendingChallenge | undefined> {
    const raw = await this.client.getDel(this.key(sessionId));
    if (raw === null) {
      return undefined;
    }
    return this.deserialize(raw);
  }

  async restoreIfAbsent(sessionId: string, entry: PendingChallenge): Promise<void> {
    const remainingMs = this.ttlSeconds * 1000 - (Date.now() - entry.mintedAt);
    if (remainingMs <= 0) {
      // The original window has already elapsed — same outcome as just
      // not restoring: the next pop() finds nothing either way.
      return;
    }
    const value = this.serialize(entry.challenge, entry.mintedAt);
    await this.client.set(this.key(sessionId), value, {
      condition: "NX",
      expiration: { type: "EX", value: Math.ceil(remainingMs / 1000) },
    });
  }
}

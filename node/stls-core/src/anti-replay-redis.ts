/**
 * anti-replay-redis.ts
 * ----------------------
 * RedisAntiReplayWindow — Redis backend for the anti-replay window
 * (issue #100), for multi-replica server deployments. Port of
 * python/stls-core/src/stls_core/stls_core_anti_replay.py's
 * RedisAntiReplayWindow. Same split as session.ts/session-redis.ts and
 * identity-challenge-cache.ts/identity-challenge-cache-redis.ts.
 *
 * Redis layout:
 *   {prefix}:{sessionId}:{ivHex}  ->  "1"   TTL = windowSeconds
 *
 * checkAndMark() uses SET NX EX in a single round trip — atomically
 * both the "has this been seen" check and the "mark it seen" write, so
 * two concurrent requests (even on different replicas) replaying the
 * same envelope can never both pass.
 */

import { createClient, type RedisClientType } from "redis";

export class RedisAntiReplayWindow {
  private constructor(
    private readonly client: RedisClientType,
    private readonly prefix: string,
    private readonly windowSeconds: number,
  ) {}

  static async connect(options: {
    url?: string;
    prefix?: string;
    windowSeconds?: number;
  } = {}): Promise<RedisAntiReplayWindow> {
    const windowSeconds = options.windowSeconds ?? 300;
    if (!Number.isInteger(windowSeconds) || windowSeconds <= 0) {
      throw new Error(`RedisAntiReplayWindow windowSeconds must be a positive integer, got ${windowSeconds}`);
    }

    const client: RedisClientType = createClient({
      url: options.url ?? "redis://localhost:6379",
    });
    await client.connect();

    return new RedisAntiReplayWindow(client, options.prefix ?? "stls:ar", windowSeconds);
  }

  /** Closes the Redis connection. Call on process shutdown. */
  async close(): Promise<void> {
    await this.client.quit();
  }

  private key(sessionId: string, iv: Buffer): string {
    return `${this.prefix}:${sessionId}:${iv.toString("hex")}`;
  }

  async checkAndMark(sessionId: string, iv: Buffer): Promise<boolean> {
    const accepted = await this.client.set(this.key(sessionId, iv), "1", {
      condition: "NX",
      expiration: { type: "EX", value: this.windowSeconds },
    });
    if (accepted === null) {
      // eslint-disable-next-line no-console
      console.warn(`RedisAntiReplayWindow: replay detected for sessionId=${sessionId}`);
      return false;
    }
    return true;
  }
}

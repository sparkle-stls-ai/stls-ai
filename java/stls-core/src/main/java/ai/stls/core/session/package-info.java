/**
 * Server-side session cache: {@link ai.stls.core.session.SessionCache},
 * {@link ai.stls.core.session.InMemorySessionCache} (LRU+TTL, in-process)
 * and {@link ai.stls.core.session.SessionCacheFactory}.
 *
 * Port of python/stls-core's stls_core_session.py (memory backend) and
 * node/stls-core's session.ts.
 *
 * Not yet ported: the Redis-backed implementation (python/stls-core's
 * RedisSessionCache / node/stls-core's session-redis.ts) — multi-instance
 * scale-out needs it, a single instance doesn't.
 */
package ai.stls.core.session;

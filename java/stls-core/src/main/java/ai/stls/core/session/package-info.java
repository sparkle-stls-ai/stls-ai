/**
 * Server-side session cache: {@link ai.stls.core.session.SessionCache},
 * {@link ai.stls.core.session.InMemorySessionCache} (LRU+TTL, in-process),
 * {@link ai.stls.core.session.RedisSessionCache} (multi-instance
 * scale-out, built on Lettuce) and
 * {@link ai.stls.core.session.SessionCacheFactory}, which selects
 * between them via {@code SESSION_CACHE_BACKEND}.
 *
 * Port of python/stls-core's stls_core_session.py (both backends) and
 * node/stls-core's session.ts / session-redis.ts.
 */
package ai.stls.core.session;

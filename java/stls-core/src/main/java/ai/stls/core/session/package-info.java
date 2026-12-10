/**
 * Not yet ported. Target: the server-side session cache (kid/session_id
 * -&gt; derived key material, TTL/eviction), in-memory and Redis-backed.
 *
 * Port from:
 * - python/stls-core/src/stls_core/stls_core_session.py (memory + Redis)
 * - node/stls-core/src/session.ts (memory) and session-redis.ts (Redis)
 *
 * Redis-backed variant persists only {@link ai.stls.core.crypto.DerivedKeys}
 * (see issue #20), never the raw session key — same design constraint
 * as the Python/Node counterparts.
 */
package ai.stls.core.session;

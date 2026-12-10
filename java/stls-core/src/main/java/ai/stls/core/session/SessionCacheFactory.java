package ai.stls.core.session;

/**
 * Builds the {@link SessionCache} backend based on
 * {@code SESSION_CACHE_BACKEND}.
 *
 * Port of SessionCacheFactory in python/stls-core and node/stls-core
 * (session.ts) — {@code "redis"} is recognized but not yet implemented
 * here (no Redis-backed {@link SessionCache} has been ported; see
 * python/stls-core's RedisSessionCache / node/stls-core's
 * session-redis.ts for the target).
 */
public final class SessionCacheFactory {

    private SessionCacheFactory() {
    }

    public static SessionCache build() {
        String backend = envOr("SESSION_CACHE_BACKEND", "memory").trim().toLowerCase();

        if (backend.equals("memory")) {
            return new InMemorySessionCache();
        }

        if (backend.equals("redis")) {
            throw new UnsupportedOperationException(
                    "SessionCacheFactory: SESSION_CACHE_BACKEND='redis' is not yet ported to "
                            + "java/stls-core (see python/stls-core's RedisSessionCache / "
                            + "node/stls-core's session-redis.ts for the target). Use 'memory' for now.");
        }

        throw new IllegalArgumentException(
                "SessionCacheFactory: SESSION_CACHE_BACKEND='" + backend
                        + "' not recognized. Supported values: 'memory' (default), 'redis' (not yet ported).");
    }

    private static String envOr(String name, String fallback) {
        String value = System.getenv(name);
        return (value == null || value.isBlank()) ? fallback : value;
    }
}

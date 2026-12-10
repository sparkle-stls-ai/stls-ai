package ai.stls.core.session;

/**
 * Builds the {@link SessionCache} backend based on
 * {@code SESSION_CACHE_BACKEND}.
 *
 * Port of SessionCacheFactory in python/stls-core and node/stls-core
 * (session.ts).
 *
 * Environment variables:
 * <ul>
 *   <li>{@code SESSION_CACHE_BACKEND} — {@code memory} (default) | {@code redis}.</li>
 *   <li>{@code SESSION_CACHE_REDIS_URL} (redis only, default {@code redis://localhost:6379}).</li>
 *   <li>{@code SESSION_CACHE_REDIS_NAMESPACE} (redis only, default {@code stls:sc}) — Redis key prefix.</li>
 *   <li>{@code SESSION_CACHE_TTL} / {@code STLS_SESSION_TTL} (default 3600) — idle TTL in seconds, both backends.</li>
 *   <li>{@code STLS_SESSION_CACHE_MAX} (memory only, default 256) — max entries, LRU-evicted.</li>
 *   <li>{@code SESSION_KEY_MAX_AGE_SECONDS} (default 0, disabled) — absolute key-rotation max-age, both backends.</li>
 * </ul>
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
            String url = envOr("SESSION_CACHE_REDIS_URL", "redis://localhost:6379");
            String prefix = envOr("SESSION_CACHE_REDIS_NAMESPACE", "stls:sc");
            long ttlSeconds = Long.parseLong(envOr("SESSION_CACHE_TTL", envOr("STLS_SESSION_TTL", "3600")));
            long maxAgeSeconds = Long.parseLong(envOr("SESSION_KEY_MAX_AGE_SECONDS", "0"));
            return RedisSessionCache.connect(RedisSessionCacheOptions.of()
                    .withUrl(url)
                    .withPrefix(prefix)
                    .withTtlSeconds(ttlSeconds)
                    .withMaxAgeSeconds(maxAgeSeconds));
        }

        throw new IllegalArgumentException(
                "SessionCacheFactory: SESSION_CACHE_BACKEND='" + backend
                        + "' not recognized. Supported values: 'memory' (default), 'redis'.");
    }

    private static String envOr(String name, String fallback) {
        String value = System.getenv(name);
        return (value == null || value.isBlank()) ? fallback : value;
    }
}

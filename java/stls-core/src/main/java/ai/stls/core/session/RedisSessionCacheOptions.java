package ai.stls.core.session;

/**
 * Options for {@link RedisSessionCache#connect}. Port of the
 * {@code options} parameter of node/stls-core's
 * {@code RedisSessionCache.connect()} (session-redis.ts) / the keyword
 * arguments of python/stls-core's equivalent.
 *
 * Every field is optional (null = use the default); build with
 * {@link #of()} and the {@code with*} methods.
 */
public record RedisSessionCacheOptions(
        /** Defaults to {@code "redis://localhost:6379"} when null. */
        String url,
        /** Redis key prefix. Defaults to {@code "stls:sc"} when null. */
        String prefix,
        /** Idle TTL, sliding (renewed on every {@code get()} via GETEX). Defaults to 3600 when null. */
        Long ttlSeconds,
        /** Absolute key-rotation max-age (issue #6). 0/null disables the check entirely. */
        Long maxAgeSeconds) {

    public static RedisSessionCacheOptions of() {
        return new RedisSessionCacheOptions(null, null, null, null);
    }

    public RedisSessionCacheOptions withUrl(String url) {
        return new RedisSessionCacheOptions(url, prefix, ttlSeconds, maxAgeSeconds);
    }

    public RedisSessionCacheOptions withPrefix(String prefix) {
        return new RedisSessionCacheOptions(url, prefix, ttlSeconds, maxAgeSeconds);
    }

    public RedisSessionCacheOptions withTtlSeconds(long ttlSeconds) {
        return new RedisSessionCacheOptions(url, prefix, ttlSeconds, maxAgeSeconds);
    }

    public RedisSessionCacheOptions withMaxAgeSeconds(long maxAgeSeconds) {
        return new RedisSessionCacheOptions(url, prefix, ttlSeconds, maxAgeSeconds);
    }
}

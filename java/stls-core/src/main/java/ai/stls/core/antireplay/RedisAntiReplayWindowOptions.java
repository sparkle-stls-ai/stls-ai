package ai.stls.core.antireplay;

/**
 * Options for {@link RedisAntiReplayWindow#connect}. Every field is
 * optional (null = use the default); build with {@link #of()} and the
 * {@code with*} methods. Same pattern as
 * {@link ai.stls.core.session.RedisSessionCacheOptions}.
 */
public record RedisAntiReplayWindowOptions(
        /** Defaults to {@code "redis://localhost:6379"} when null. */
        String url,
        /** Redis key prefix. Defaults to {@code "stls:ar"} when null. */
        String prefix,
        /** How long a seen IV is remembered. Defaults to 300 when null. */
        Long windowSeconds) {

    public static RedisAntiReplayWindowOptions of() {
        return new RedisAntiReplayWindowOptions(null, null, null);
    }

    public RedisAntiReplayWindowOptions withUrl(String url) {
        return new RedisAntiReplayWindowOptions(url, prefix, windowSeconds);
    }

    public RedisAntiReplayWindowOptions withPrefix(String prefix) {
        return new RedisAntiReplayWindowOptions(url, prefix, windowSeconds);
    }

    public RedisAntiReplayWindowOptions withWindowSeconds(long windowSeconds) {
        return new RedisAntiReplayWindowOptions(url, prefix, windowSeconds);
    }
}

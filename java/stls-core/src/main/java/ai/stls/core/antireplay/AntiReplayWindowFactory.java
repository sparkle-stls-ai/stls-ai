package ai.stls.core.antireplay;

/**
 * Builds the {@link AntiReplayWindow} backend based on
 * {@code STLS_ANTI_REPLAY_BACKEND}. Port of AntiReplayWindowFactory in
 * python/stls-core and node/stls-core (anti-replay.ts).
 *
 * Environment variables:
 * <ul>
 *   <li>{@code STLS_ANTI_REPLAY_BACKEND} — {@code memory} (default) | {@code redis}.</li>
 *   <li>{@code STLS_ANTI_REPLAY_WINDOW_SECONDS} (default 300) — how long a seen IV is remembered, both backends.</li>
 *   <li>{@code STLS_ANTI_REPLAY_REDIS_URL} (redis only, default {@code redis://localhost:6379}).</li>
 *   <li>{@code STLS_ANTI_REPLAY_REDIS_NAMESPACE} (redis only, default {@code stls:ar}) — Redis key prefix.</li>
 *   <li>{@code STLS_ANTI_REPLAY_CACHE_MAX} (memory only, default 100000) — LRU bound on tracked (sessionId, iv) pairs.</li>
 * </ul>
 */
public final class AntiReplayWindowFactory {

    private AntiReplayWindowFactory() {
    }

    public static AntiReplayWindow build() {
        String backend = envOr("STLS_ANTI_REPLAY_BACKEND", "memory").trim().toLowerCase();
        long windowSeconds = Long.parseLong(envOr("STLS_ANTI_REPLAY_WINDOW_SECONDS", "300"));

        if (backend.equals("redis")) {
            String url = envOr("STLS_ANTI_REPLAY_REDIS_URL", "redis://localhost:6379");
            String prefix = envOr("STLS_ANTI_REPLAY_REDIS_NAMESPACE", "stls:ar");
            return RedisAntiReplayWindow.connect(RedisAntiReplayWindowOptions.of()
                    .withUrl(url)
                    .withPrefix(prefix)
                    .withWindowSeconds(windowSeconds));
        }

        if (backend.equals("memory")) {
            int maxSize = Integer.parseInt(envOr("STLS_ANTI_REPLAY_CACHE_MAX", "100000"));
            return new InMemoryAntiReplayWindow(windowSeconds, maxSize);
        }

        throw new IllegalArgumentException(
                "AntiReplayWindowFactory: STLS_ANTI_REPLAY_BACKEND='" + backend
                        + "' not recognized. Supported values: 'memory' (default), 'redis'.");
    }

    private static String envOr(String name, String fallback) {
        String value = System.getenv(name);
        return (value == null || value.isBlank()) ? fallback : value;
    }
}

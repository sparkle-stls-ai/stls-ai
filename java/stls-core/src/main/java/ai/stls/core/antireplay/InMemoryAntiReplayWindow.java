package ai.stls.core.antireplay;

import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.concurrent.CompletableFuture;

/**
 * (sessionId, iv) -> expiry timestamp, LRU-bounded, single process.
 * Does not survive a process restart nor a multi-replica scale-out —
 * for multi-replica servers use {@link RedisAntiReplayWindow}.
 *
 * Port of InMemoryAntiReplayWindow in python/stls-core
 * (stls_core_anti_replay.py) and node/stls-core (anti-replay.ts).
 * {@code synchronized} throughout, same reasoning as
 * {@link ai.stls.core.session.InMemorySessionCache}: a Spring Boot
 * deployment is genuinely multi-threaded.
 *
 * Environment variables:
 * <ul>
 *   <li>{@code STLS_ANTI_REPLAY_WINDOW_SECONDS} (default 300) — how long a seen IV is remembered.</li>
 *   <li>{@code STLS_ANTI_REPLAY_CACHE_MAX} (default 100000) — LRU bound on tracked (sessionId, iv) pairs.
 *       This tracks every message, not every session, so it needs a much higher ceiling than SessionCache.
 *       Evicting an entry before its TTL expires (cache full under load) logs a throttled warning: the
 *       effective replay-protection window is shrinking below {@code STLS_ANTI_REPLAY_WINDOW_SECONDS}.
 *       Raise this, or switch to {@link RedisAntiReplayWindow} (no artificial cap), if seen.</li>
 * </ul>
 */
public final class InMemoryAntiReplayWindow implements AntiReplayWindow {

    /** Minimum gap between "evicted before expiry" warnings, so sustained
     * capacity pressure logs one periodic signal instead of one line per
     * evicted message. */
    private static final long EARLY_EVICTION_WARN_THROTTLE_MILLIS = 10_000L;

    private final long windowMillis;
    private final int maxSize;
    private final LinkedHashMap<String, Long> store = new LinkedHashMap<>();
    private final Object lock = new Object();
    private long lastEarlyEvictionWarnMillis = 0L;

    public InMemoryAntiReplayWindow() {
        this(
                Long.parseLong(envOr("STLS_ANTI_REPLAY_WINDOW_SECONDS", "300")),
                Integer.parseInt(envOr("STLS_ANTI_REPLAY_CACHE_MAX", "100000")));
    }

    public InMemoryAntiReplayWindow(long windowSeconds, int maxSize) {
        if (windowSeconds <= 0) {
            throw new IllegalArgumentException(
                    "InMemoryAntiReplayWindow windowSeconds must be a positive integer, got " + windowSeconds);
        }
        if (maxSize <= 0) {
            throw new IllegalArgumentException(
                    "InMemoryAntiReplayWindow maxSize must be a positive integer, got " + maxSize);
        }
        this.windowMillis = windowSeconds * 1000L;
        this.maxSize = maxSize;
    }

    private static String envOr(String name, String fallback) {
        String value = System.getenv(name);
        return (value == null || value.isBlank()) ? fallback : value;
    }

    private static String key(String sessionId, byte[] iv) {
        return sessionId + ":" + HexFormat.of().formatHex(iv);
    }

    @Override
    public CompletableFuture<Boolean> checkAndMark(String sessionId, byte[] iv) {
        String key = key(sessionId, iv);
        long now = System.currentTimeMillis();

        synchronized (lock) {
            Long expiryMs = store.get(key);
            if (expiryMs != null && now < expiryMs) {
                System.getLogger(InMemoryAntiReplayWindow.class.getName()).log(
                        System.Logger.Level.WARNING,
                        "InMemoryAntiReplayWindow: replay detected for sessionId={0}", sessionId);
                return CompletableFuture.completedFuture(false);
            }

            store.remove(key);
            while (store.size() >= maxSize) {
                var oldest = store.entrySet().iterator();
                if (!oldest.hasNext()) {
                    break;
                }
                var entry = oldest.next();
                if (entry.getValue() > now
                        && now - lastEarlyEvictionWarnMillis >= EARLY_EVICTION_WARN_THROTTLE_MILLIS) {
                    System.getLogger(InMemoryAntiReplayWindow.class.getName()).log(
                            System.Logger.Level.WARNING,
                            "InMemoryAntiReplayWindow: evicting a not-yet-expired entry because "
                                    + "STLS_ANTI_REPLAY_CACHE_MAX ({0}) was reached — the effective "
                                    + "replay-protection window is shrinking below "
                                    + "STLS_ANTI_REPLAY_WINDOW_SECONDS under this load; increase "
                                    + "STLS_ANTI_REPLAY_CACHE_MAX or switch STLS_ANTI_REPLAY_BACKEND=redis",
                            maxSize);
                    lastEarlyEvictionWarnMillis = now;
                }
                oldest.remove();
            }
            store.put(key, now + windowMillis);
            return CompletableFuture.completedFuture(true);
        }
    }

    public int size() {
        synchronized (lock) {
            return store.size();
        }
    }
}

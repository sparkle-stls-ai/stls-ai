package ai.stls.core.session;

import ai.stls.core.crypto.StlsDirection;
import ai.stls.core.crypto.StlsTransport;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;

/**
 * In-process LRU+TTL cache. Does not survive process restarts or
 * multi-instance scale-out — equivalent to InMemorySessionCache on the
 * Python/Node side.
 *
 * Port of InMemorySessionCache in python/stls-core
 * (stls_core_session.py) and node/stls-core (session.ts). Unlike
 * those two (Python: single-threaded-per-request but not internally
 * locked; Node: single-threaded event loop, no concurrency to guard
 * against), every method here is {@code synchronized}: a Spring Boot
 * deployment is genuinely multi-threaded, and this cache is meant to be
 * shared across request-handling threads.
 *
 * Environment variables:
 * <ul>
 *   <li>{@code STLS_SESSION_CACHE_MAX} (default 256) — max entries, LRU-evicted.</li>
 *   <li>{@code SESSION_CACHE_TTL} / {@code STLS_SESSION_TTL} (default 3600) —
 *       idle TTL in seconds, slides on every {@link #get}.</li>
 *   <li>{@code SESSION_KEY_MAX_AGE_SECONDS} (default 0, disabled) — absolute
 *       key-rotation max-age in seconds, since creation, never settable by a
 *       client. {@code get()} also expires a session once its AGE exceeds
 *       this value, on top of, not instead of, the idle TTL. See issue #6.</li>
 * </ul>
 */
public final class InMemorySessionCache implements SessionCache {

    private final int maxSize;
    private final long ttlMillis;
    private final long maxAgeMillis;
    private final LinkedHashMap<String, CacheEntry> store = new LinkedHashMap<>();
    private final Object lock = new Object();

    private record CacheEntry(StlsTransport transport, String kid, long createdAtMs, long lastAccessMs) {
        CacheEntry withLastAccess(long now) {
            return new CacheEntry(transport, kid, createdAtMs, now);
        }
    }

    public InMemorySessionCache() {
        this(
                Integer.parseInt(envOr("STLS_SESSION_CACHE_MAX", "256")),
                Long.parseLong(envOr("SESSION_CACHE_TTL", envOr("STLS_SESSION_TTL", "3600"))),
                Long.parseLong(envOr("SESSION_KEY_MAX_AGE_SECONDS", "0")));
    }

    public InMemorySessionCache(int maxSize, long ttlSeconds, long maxAgeSeconds) {
        this.maxSize = maxSize;
        this.ttlMillis = ttlSeconds * 1000L;
        this.maxAgeMillis = maxAgeSeconds * 1000L;
    }

    private static String envOr(String name, String fallback) {
        String value = System.getenv(name);
        return (value == null || value.isBlank()) ? fallback : value;
    }

    @Override
    public CompletableFuture<Void> put(String sessionId, String kid, byte[] sessionKey, StlsDirection direction) {
        long now = System.currentTimeMillis();
        StlsTransport transport = new StlsTransport(sessionKey, sessionId, direction);

        synchronized (lock) {
            CacheEntry existing = store.get(sessionId);
            if (existing != null) {
                // Preserves the original createdAtMs — a put() on an
                // already known sessionId is a redundant/idempotent
                // re-registration, not a brand new session, so its
                // max-age clock must not reset.
                store.remove(sessionId);
                store.put(sessionId, new CacheEntry(transport, kid, existing.createdAtMs(), now));
            } else {
                if (store.size() >= maxSize) {
                    var oldest = store.keySet().iterator();
                    if (oldest.hasNext()) {
                        oldest.next();
                        oldest.remove();
                    }
                }
                store.put(sessionId, new CacheEntry(transport, kid, now, now));
            }
        }
        return CompletableFuture.completedFuture(null);
    }

    @Override
    public CompletableFuture<Optional<StlsTransport>> get(String sessionId) {
        synchronized (lock) {
            CacheEntry entry = store.get(sessionId);
            if (entry == null) {
                return CompletableFuture.completedFuture(Optional.empty());
            }

            long now = System.currentTimeMillis();
            if (now - entry.lastAccessMs() > ttlMillis) {
                store.remove(sessionId);
                return CompletableFuture.completedFuture(Optional.empty());
            }
            if (maxAgeMillis > 0 && now - entry.createdAtMs() > maxAgeMillis) {
                store.remove(sessionId);
                return CompletableFuture.completedFuture(Optional.empty());
            }

            // LRU refresh + sliding TTL: re-insert at the end
            // (LinkedHashMap preserves insertion order, equivalent to
            // Python's OrderedDict.move_to_end() / Node's Map
            // delete+set). createdAtMs is NOT refreshed here.
            store.remove(sessionId);
            CacheEntry refreshed = entry.withLastAccess(now);
            store.put(sessionId, refreshed);
            return CompletableFuture.completedFuture(Optional.of(refreshed.transport()));
        }
    }

    @Override
    public CompletableFuture<Boolean> remove(String sessionId) {
        synchronized (lock) {
            return CompletableFuture.completedFuture(store.remove(sessionId) != null);
        }
    }

    @Override
    public CompletableFuture<Integer> purgeExpired() {
        synchronized (lock) {
            long now = System.currentTimeMillis();
            int removed = 0;
            var it = store.entrySet().iterator();
            while (it.hasNext()) {
                Map.Entry<String, CacheEntry> e = it.next();
                CacheEntry entry = e.getValue();
                boolean idleExpired = now - entry.lastAccessMs() > ttlMillis;
                boolean maxAgeExpired = maxAgeMillis > 0 && now - entry.createdAtMs() > maxAgeMillis;
                if (idleExpired || maxAgeExpired) {
                    it.remove();
                    removed++;
                }
            }
            return CompletableFuture.completedFuture(removed);
        }
    }

    @Override
    public CompletableFuture<Integer> size() {
        synchronized (lock) {
            return CompletableFuture.completedFuture(store.size());
        }
    }

    /**
     * Non-mutating: unlike {@link #get}, never evicts or refreshes the
     * entry — just answers the question. Must still apply the same
     * TTL/max-age expiry rules get() does, or it would say {@code true}
     * for a session get() would already refuse to return (external
     * review finding, 2026-12).
     */
    @Override
    public CompletableFuture<Boolean> has(String sessionId) {
        synchronized (lock) {
            CacheEntry entry = store.get(sessionId);
            if (entry == null) {
                return CompletableFuture.completedFuture(false);
            }
            long now = System.currentTimeMillis();
            if (now - entry.lastAccessMs() > ttlMillis) {
                return CompletableFuture.completedFuture(false);
            }
            if (maxAgeMillis > 0 && now - entry.createdAtMs() > maxAgeMillis) {
                return CompletableFuture.completedFuture(false);
            }
            return CompletableFuture.completedFuture(true);
        }
    }
}

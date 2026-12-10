package ai.stls.core.auth;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Periodic task that reloads keys from the loader into Redis. Per-
 * namespace distributed lock. Port of {@code BackgroundRefresher} in
 * python/stls-core and node/stls-core (auth/manager.ts).
 */
public final class BackgroundRefresher {

    private final ApiKeyLoader loader;
    private final RedisKeyCache cache;
    private final long intervalSeconds;
    private final boolean distributed;
    private final String namespace;
    private final String lockKey;
    private final String nodeId;

    private ScheduledExecutorService scheduler;
    private volatile boolean stopped = true;

    public BackgroundRefresher(ApiKeyLoader loader, RedisKeyCache cache, BackgroundRefresherOptions options) {
        this.loader = loader;
        this.cache = cache;
        this.intervalSeconds = options.interval() != null ? options.interval() : AuthConstants.DEFAULT_REFRESH_INTERVAL_SECONDS;
        this.distributed = options.distributed() == null || options.distributed();
        this.namespace = options.namespace() != null ? options.namespace() : "stls";
        this.lockKey = "stls:refresh:lock:" + this.namespace;
        this.nodeId = hostname() + ":" + ProcessHandle.current().pid();
    }

    private static String hostname() {
        try {
            return InetAddress.getLocalHost().getHostName();
        } catch (UnknownHostException e) {
            return "unknown-host";
        }
    }

    public boolean running() {
        return !stopped;
    }

    public synchronized CompletableFuture<Void> start() {
        if (running()) {
            return CompletableFuture.completedFuture(null);
        }
        stopped = false;
        scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "stls-auth-background-refresher");
            t.setDaemon(true);
            return t;
        });
        scheduleNext();
        return CompletableFuture.completedFuture(null);
    }

    public synchronized CompletableFuture<Void> stop() {
        stopped = true;
        if (scheduler != null) {
            scheduler.shutdownNow();
            scheduler = null;
        }
        return CompletableFuture.completedFuture(null);
    }

    /** Forces an immediate reload, bypassing the distributed lock. */
    public CompletableFuture<Integer> trigger() {
        return doRefresh(true);
    }

    private void scheduleNext() {
        ScheduledExecutorService currentScheduler = scheduler;
        if (currentScheduler == null || currentScheduler.isShutdown()) {
            return;
        }
        currentScheduler.schedule(() -> doRefresh(false).whenComplete((count, error) -> {
            if (!stopped) {
                scheduleNext();
            }
        }), intervalSeconds, TimeUnit.SECONDS);
    }

    private CompletableFuture<Integer> doRefresh(boolean force) {
        boolean[] acquired = {false};

        CompletableFuture<Boolean> lockStage = (distributed && cache != null && !force)
                ? cache.tryAcquireLock(lockKey, nodeId, intervalSeconds + 30)
                : CompletableFuture.completedFuture(true);

        return lockStage.thenCompose(gotLock -> {
            if (distributed && cache != null && !force && !gotLock) {
                return CompletableFuture.completedFuture(0);
            }
            acquired[0] = distributed && cache != null && !force;

            return loader.loadAll()
                    .thenCompose((List<KeyRecord> records) ->
                            cache != null ? cache.bulkReload(records) : CompletableFuture.completedFuture(records.size()))
                    .exceptionally(error -> 0)
                    .thenCompose(count -> {
                        if (acquired[0]) {
                            return cache.releaseLock(lockKey, nodeId).thenApply(v -> count);
                        }
                        return CompletableFuture.completedFuture(count);
                    });
        });
    }
}

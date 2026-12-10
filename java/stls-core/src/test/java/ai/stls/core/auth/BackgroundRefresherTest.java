package ai.stls.core.auth;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for {@link BackgroundRefresher}, using a {@link StaticLoader}
 * and no Redis cache (cache == null) — the refresher's own scheduling
 * and distributed-lock-skip logic doesn't need a real cache to verify.
 * {@link RedisKeyCacheTest} and {@link ApiKeyManagerTest} already cover
 * the distributed-lock path end-to-end against a real Redis.
 */
class BackgroundRefresherTest {

    private StaticLoader loaderWithRecords(int count) {
        List<KeyRecord> records = new java.util.ArrayList<>();
        for (int i = 0; i < count; i++) {
            records.add(KeyRecord.of(ApiKeyCrypto.hashKey("key-" + i), "client-" + i));
        }
        return new StaticLoader(records);
    }

    @Test
    void notRunningBeforeStart() {
        BackgroundRefresher refresher = new BackgroundRefresher(loaderWithRecords(0), null, BackgroundRefresherOptions.of());
        assertFalse(refresher.running());
    }

    @Test
    void startMakesItRunningAndStopStopsIt() {
        BackgroundRefresher refresher = new BackgroundRefresher(loaderWithRecords(0), null,
                BackgroundRefresherOptions.of().withInterval(3600));
        refresher.start().join();
        assertTrue(refresher.running());

        refresher.stop().join();
        assertFalse(refresher.running());
    }

    @Test
    void startIsIdempotentWhileAlreadyRunning() {
        BackgroundRefresher refresher = new BackgroundRefresher(loaderWithRecords(0), null,
                BackgroundRefresherOptions.of().withInterval(3600));
        refresher.start().join();
        refresher.start().join(); // must not throw or create a second scheduler
        assertTrue(refresher.running());
        refresher.stop().join();
    }

    @Test
    void triggerForcesAnImmediateReloadBypassingTheLock() {
        BackgroundRefresher refresher = new BackgroundRefresher(loaderWithRecords(3), null,
                BackgroundRefresherOptions.of().withInterval(3600).withDistributed(true));
        int count = refresher.trigger().join();
        assertEquals(3, count);
    }

    @Test
    void triggerWorksEvenWhenNotStarted() {
        BackgroundRefresher refresher = new BackgroundRefresher(loaderWithRecords(1), null, BackgroundRefresherOptions.of());
        assertFalse(refresher.running());
        assertEquals(1, refresher.trigger().join());
    }

    @Test
    void stopWithoutStartIsANoOp() {
        BackgroundRefresher refresher = new BackgroundRefresher(loaderWithRecords(0), null, BackgroundRefresherOptions.of());
        refresher.stop().join();
        assertFalse(refresher.running());
    }
}

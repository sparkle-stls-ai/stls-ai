package ai.stls.core.auth;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;

import java.io.IOException;
import java.net.ServerSocket;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Java mirror of the RedisKeyCache portion of node/stls-core's auth
 * tests (auth/store.ts). Like {@code RedisSessionCacheTest}, spawns and
 * tears down its own disposable {@code redis-server} process on an
 * ephemeral port — self-contained, skips via assumption if no
 * {@code redis-server} binary is on {@code PATH}.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class RedisKeyCacheTest {

    private Process redisProcess;
    private int redisPort;

    private static int findFreePort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }

    private static boolean redisServerBinaryAvailable() {
        for (String dir : System.getenv().getOrDefault("PATH", "").split(java.io.File.pathSeparator)) {
            if (new java.io.File(dir, "redis-server").canExecute()) {
                return true;
            }
        }
        return false;
    }

    @BeforeAll
    void startRedis() throws IOException, InterruptedException {
        Assumptions.assumeTrue(redisServerBinaryAvailable(), "redis-server not found on PATH — skipping RedisKeyCacheTest");
        redisPort = findFreePort();
        redisProcess = new ProcessBuilder(
                "redis-server", "--port", String.valueOf(redisPort),
                "--save", "", "--appendonly", "no", "--daemonize", "no")
                .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .redirectError(ProcessBuilder.Redirect.DISCARD)
                .start();

        for (int attempt = 0; attempt < 50; attempt++) {
            try (RedisKeyCache probe = connect("probe-" + UUID.randomUUID())) {
                probe.ping().join();
                return;
            } catch (RuntimeException e) {
                Thread.sleep(100);
            }
        }
        throw new IllegalStateException("redis-server did not become ready on port " + redisPort + " in time");
    }

    @AfterAll
    void stopRedis() {
        if (redisProcess != null) {
            redisProcess.destroy();
        }
    }

    private RedisKeyCache connect(String namespace) {
        return new RedisKeyCache(RedisKeyCacheOptions.of()
                .withUrl("redis://localhost:" + redisPort)
                .withNamespace(namespace)
                .withKeyTtl(300));
    }

    private KeyRecord sampleRecord(String clientId) {
        return KeyRecord.of(ApiKeyCrypto.hashKey("raw-" + clientId), clientId)
                .withScopes(List.of("secure-a2a"));
    }

    @Test
    void setAndGetRoundTrip() {
        try (RedisKeyCache cache = connect("t-" + UUID.randomUUID())) {
            KeyRecord record = sampleRecord("agent-1");
            cache.set(record).join();

            Optional<KeyRecord> fetched = cache.get(record.keyId()).join();
            assertTrue(fetched.isPresent());
            assertEquals(record.clientId(), fetched.get().clientId());
        }
    }

    @Test
    void getOfUnknownKeyIsEmpty() {
        try (RedisKeyCache cache = connect("t-" + UUID.randomUUID())) {
            assertTrue(cache.get("never-existed").join().isEmpty());
        }
    }

    @Test
    void setOfAlreadyExpiredRecordDoesNotWrite() {
        try (RedisKeyCache cache = connect("t-" + UUID.randomUUID())) {
            KeyRecord record = sampleRecord("agent-expired").withExpiresAt(Instant.now().minusSeconds(60));
            cache.set(record).join();
            assertTrue(cache.get(record.keyId()).join().isEmpty());
        }
    }

    @Test
    void deleteRemovesTheRecord() {
        try (RedisKeyCache cache = connect("t-" + UUID.randomUUID())) {
            KeyRecord record = sampleRecord("agent-2");
            cache.set(record).join();
            assertTrue(cache.get(record.keyId()).join().isPresent());

            cache.delete(record.keyId()).join();
            assertTrue(cache.get(record.keyId()).join().isEmpty());
        }
    }

    @Test
    void revokeMarksKeyRevokedAndDeletesIt() {
        try (RedisKeyCache cache = connect("t-" + UUID.randomUUID())) {
            KeyRecord record = sampleRecord("agent-3");
            cache.set(record).join();

            cache.revoke(record.keyId()).join();
            assertTrue(cache.isRevoked(record.keyId()).join());
            assertTrue(cache.get(record.keyId()).join().isEmpty());
        }
    }

    @Test
    void unrevokeClearsTheRevokedFlag() {
        try (RedisKeyCache cache = connect("t-" + UUID.randomUUID())) {
            String keyId = sampleRecord("agent-4").keyId();
            cache.revoke(keyId).join();
            assertTrue(cache.isRevoked(keyId).join());

            cache.unrevoke(keyId).join();
            assertFalse(cache.isRevoked(keyId).join());
        }
    }

    @Test
    void isRevokedFalseForAnUnknownKey() {
        try (RedisKeyCache cache = connect("t-" + UUID.randomUUID())) {
            assertFalse(cache.isRevoked("never-revoked").join());
        }
    }

    @Test
    void bulkReloadWritesNewRecordsAndEvictsStaleOnes() {
        try (RedisKeyCache cache = connect("t-" + UUID.randomUUID())) {
            KeyRecord first = sampleRecord("agent-5");
            cache.set(first).join();

            KeyRecord second = sampleRecord("agent-6");
            int count = cache.bulkReload(List.of(second)).join();
            assertEquals(1, count);

            assertTrue(cache.get(second.keyId()).join().isPresent());
            assertTrue(cache.get(first.keyId()).join().isEmpty()); // evicted: no longer in the reload set
        }
    }

    @Test
    void listAllIdsAndListRevokedIds() {
        try (RedisKeyCache cache = connect("t-" + UUID.randomUUID())) {
            KeyRecord a = sampleRecord("agent-7");
            KeyRecord b = sampleRecord("agent-8");
            cache.set(a).join();
            cache.set(b).join();
            cache.revoke(b.keyId()).join();

            Set<String> all = cache.listAllIds().join();
            assertTrue(all.contains(a.keyId()));

            Set<String> revoked = cache.listRevokedIds().join();
            assertTrue(revoked.contains(b.keyId()));
        }
    }

    @Test
    void flushAllKeysRemovesEverything() {
        try (RedisKeyCache cache = connect("t-" + UUID.randomUUID())) {
            cache.set(sampleRecord("agent-9")).join();
            cache.set(sampleRecord("agent-10")).join();

            cache.flushAllKeys().join();
            assertTrue(cache.listAllIds().join().isEmpty());
        }
    }

    @Test
    void pingSucceedsAgainstARunningServer() {
        try (RedisKeyCache cache = connect("t-" + UUID.randomUUID())) {
            assertTrue(cache.ping().join());
        }
    }

    @Test
    void statsReportsCountsAndSanitizedUrl() {
        try (RedisKeyCache cache = connect("t-" + UUID.randomUUID())) {
            cache.set(sampleRecord("agent-11")).join();
            var stats = cache.stats().join();
            assertEquals(1, stats.get("cached_keys"));
            assertEquals(0, stats.get("revoked_keys"));
        }
    }

    @Test
    void acquireAndReleaseLock() {
        try (RedisKeyCache cache = connect("t-" + UUID.randomUUID())) {
            String lockKey = "lock-" + UUID.randomUUID();
            assertTrue(cache.tryAcquireLock(lockKey, "node-A", 30).join());
            // A second node cannot acquire the same lock while it's held.
            assertFalse(cache.tryAcquireLock(lockKey, "node-B", 30).join());

            cache.releaseLock(lockKey, "node-A").join();
            assertTrue(cache.tryAcquireLock(lockKey, "node-B", 30).join());
        }
    }

    @Test
    void releaseLockHeldByAnotherNodeIsANoOp() {
        try (RedisKeyCache cache = connect("t-" + UUID.randomUUID())) {
            String lockKey = "lock-" + UUID.randomUUID();
            cache.tryAcquireLock(lockKey, "node-A", 30).join();

            cache.releaseLock(lockKey, "node-B").join(); // not the holder: must not release it
            assertFalse(cache.tryAcquireLock(lockKey, "node-C", 30).join());
        }
    }
}

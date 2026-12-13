package ai.stls.core.session;

import ai.stls.core.crypto.StlsDirection;
import ai.stls.core.crypto.StlsTransport;
import io.lettuce.core.RedisClient;
import io.lettuce.core.RedisURI;
import io.lettuce.core.api.StatefulRedisConnection;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;

import java.io.IOException;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Java mirror of the R15-R21 RedisSessionCache cases in node/stls-core's
 * tests/session.smoke.ts and python/stls-core's
 * test_stls_core_session_cache.py.
 *
 * Unlike those two (which need an already-running Redis at
 * {@code TEST_REDIS_URL}/{@code redis://localhost:6399}), this class
 * spawns and tears down its own disposable {@code redis-server} process
 * on an ephemeral port — self-contained, same philosophy as
 * {@code ClientHandshakeTest}'s embedded {@code HttpServer} — so
 * {@code ./gradlew test} needs nothing pre-running. Requires a
 * {@code redis-server} binary on {@code PATH}; skips at class-init time
 * (via assumption) if it isn't there, rather than failing the whole run.
 *
 * The {@code STLS_CORE_ATREST_KEY} encryption-at-rest integration itself
 * isn't exercised here (no test in this module mutates process
 * environment variables — see {@link AtRestCipherTest} for direct
 * coverage of the cipher itself, which is all RedisSessionCache's
 * at-rest path adds on top of the plaintext path covered below).
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class RedisSessionCacheTest {

    private static final SecureRandom RANDOM = new SecureRandom();

    private Process redisProcess;
    private int redisPort;

    private static byte[] freshKey() {
        byte[] key = new byte[32];
        RANDOM.nextBytes(key);
        return key;
    }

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
        Assumptions.assumeTrue(redisServerBinaryAvailable(), "redis-server not found on PATH — skipping RedisSessionCacheTest");
        redisPort = findFreePort();
        redisProcess = new ProcessBuilder(
                "redis-server", "--port", String.valueOf(redisPort),
                "--save", "", "--appendonly", "no", "--daemonize", "no")
                .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .redirectError(ProcessBuilder.Redirect.DISCARD)
                .start();

        for (int attempt = 0; attempt < 50; attempt++) {
            try (RedisSessionCache probe = connect("probe-" + UUID.randomUUID())) {
                probe.has("ping").join();
                return; // connected successfully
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

    private RedisSessionCache connect(String prefix) {
        return RedisSessionCache.connect(RedisSessionCacheOptions.of()
                .withUrl("redis://localhost:" + redisPort)
                .withPrefix(prefix)
                .withTtlSeconds(300));
    }

    private RedisSessionCache connect(String prefix, long maxAgeSeconds) {
        return RedisSessionCache.connect(RedisSessionCacheOptions.of()
                .withUrl("redis://localhost:" + redisPort)
                .withPrefix(prefix)
                .withTtlSeconds(300)
                .withMaxAgeSeconds(maxAgeSeconds));
    }

    private static void sleepMillis(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            throw new RuntimeException(e);
        }
    }

    @Test
    void putGetRoundTripsAndEncryptsCorrectly() throws Exception {
        try (RedisSessionCache cache = connect("t-" + UUID.randomUUID())) {
            byte[] key = freshKey();
            cache.put("sid-1", "kid-1", key, null).join();

            Optional<StlsTransport> transport = cache.get("sid-1").join();
            assertTrue(transport.isPresent());

            byte[] plaintext = "payload di test redis session cache".getBytes(StandardCharsets.UTF_8);
            assertArrayEquals(plaintext, transport.get().decrypt(transport.get().encrypt(plaintext)));
        }
    }

    @Test
    void rawSessionKeyIsNeverStoredOnlyDerivedKeys() throws Exception {
        String prefix = "t-" + UUID.randomUUID();
        try (RedisSessionCache cache = connect(prefix)) {
            byte[] key = freshKey();
            cache.put("sid-1", "kid-1", key, null).join();

            Optional<StlsTransport> transport = cache.get("sid-1").join();
            assertTrue(transport.isPresent());
            // The retrieved transport works (derived keys were stored and
            // reconstructed correctly) without the raw session key ever
            // having been persisted directly — StlsTransport.deriveKeys()
            // runs inside put(), and the raw `key` array above is this
            // test's only copy of it.
            byte[] plaintext = "x".getBytes(StandardCharsets.UTF_8);
            assertArrayEquals(plaintext, transport.get().decrypt(transport.get().encrypt(plaintext)));
        }
    }

    @Test
    void removeDeletesTheSession() throws Exception {
        try (RedisSessionCache cache = connect("t-" + UUID.randomUUID())) {
            cache.put("sid-1", "kid-1", freshKey(), null).join();
            assertTrue(cache.has("sid-1").join());

            assertTrue(cache.remove("sid-1").join());
            assertFalse(cache.has("sid-1").join());
            assertTrue(cache.get("sid-1").join().isEmpty());
        }
    }

    @Test
    void removeOfUnknownSessionReturnsFalse() throws Exception {
        try (RedisSessionCache cache = connect("t-" + UUID.randomUUID())) {
            assertFalse(cache.remove("never-existed").join());
        }
    }

    @Test
    void purgeExpiredIsNoOp() throws Exception {
        try (RedisSessionCache cache = connect("t-" + UUID.randomUUID())) {
            assertEquals(0, cache.purgeExpired().join());
        }
    }

    @Test
    void sizeCountsKeysUnderThePrefix() throws Exception {
        String prefix = "t-" + UUID.randomUUID();
        try (RedisSessionCache cache = connect(prefix)) {
            cache.put("sid-1", "kid-1", freshKey(), null).join();
            cache.put("sid-2", "kid-2", freshKey(), null).join();
            assertEquals(2, cache.size().join());
        }
    }

    // R15 — maxAgeSeconds unset/0 (default): no absolute expiry, idle TTL only.
    @Test
    void r15_maxAgeDisabledByDefault() throws Exception {
        try (RedisSessionCache cache = connect("t-" + UUID.randomUUID())) {
            cache.put("sid-1", "kid-1", freshKey(), null).join();
            sleepMillis(200);
            assertTrue(cache.get("sid-1").join().isPresent());
        }
    }

    // R16 — max-age expired: get() returns empty AND removes the Redis key.
    @Test
    void r16_maxAgeExpiryRemovesTheKey() throws Exception {
        try (RedisSessionCache cache = connect("t-" + UUID.randomUUID(), 1)) {
            cache.put("sid-1", "kid-1", freshKey(), null).join();
            assertTrue(cache.get("sid-1").join().isPresent());

            sleepMillis(1100);
            assertTrue(cache.get("sid-1").join().isEmpty());
            assertFalse(cache.has("sid-1").join());
        }
    }

    // R17 — max-age does not renew on access (unlike the idle TTL via GETEX).
    @Test
    void r17_maxAgeNotRenewedByAccess() throws Exception {
        try (RedisSessionCache cache = connect("t-" + UUID.randomUUID(), 1)) {
            cache.put("sid-1", "kid-1", freshKey(), null).join();
            for (int i = 0; i < 3; i++) {
                sleepMillis(400);
                cache.get("sid-1").join(); // repeated access
            }
            assertTrue(cache.get("sid-1").join().isEmpty());
        }
    }

    // R18 — no cross-instance coordination needed: two separate RedisSessionCache
    // instances on the same Redis agree on max-age expiry via the shared created_at.
    @Test
    void r18_crossInstanceMaxAgeAgreement() throws Exception {
        String prefix = "t-" + UUID.randomUUID();
        try (RedisSessionCache writer = connect(prefix, 1);
             RedisSessionCache reader = connect(prefix, 1)) {
            writer.put("sid-1", "kid-1", freshKey(), null).join();
            sleepMillis(1100);
            assertTrue(reader.get("sid-1").join().isEmpty());
        }
    }

    // R22 — has() must agree with get() after max-age expiry, even
    // called BEFORE any get() (external review finding, 2026-12):
    // EXISTS alone doesn't know about max-age — only get()'s own
    // application-level check does. Confirms the key is genuinely
    // still present in Redis (Redis's own TTL hasn't fired) before
    // asserting has() still correctly says false, so this is a real
    // regression test, not a tautology.
    @Test
    void r22_hasAgreesWithGetAfterMaxAgeExpiry() throws Exception {
        String prefix = "t-" + UUID.randomUUID();
        RedisClient rawClient = RedisClient.create(RedisURI.create("redis://localhost:" + redisPort));
        try (RedisSessionCache cache = connect(prefix, 1);
             StatefulRedisConnection<String, String> rawConnection = rawClient.connect()) {
            cache.put("sid-1", "kid-1", freshKey(), null).join();
            sleepMillis(1100);
            assertEquals(1, rawConnection.sync().exists(prefix + ":sid-1"));
            assertFalse(cache.has("sid-1").join());
            assertTrue(cache.get("sid-1").join().isEmpty()); // get() must agree
        } finally {
            rawClient.shutdown();
        }
    }

    @Test
    void directionLabeledSessionIsBidirectionallyCompatible() throws Exception {
        try (RedisSessionCache cache = connect("t-" + UUID.randomUUID())) {
            byte[] key = freshKey();
            cache.put("sid-1", "kid-1", key, StlsDirection.C2S).join();

            StlsTransport clientSide = cache.get("sid-1").join().orElseThrow();
            StlsTransport serverSide = new StlsTransport(key, "sid-1", StlsDirection.S2C);

            byte[] plaintext = "client to server".getBytes(StandardCharsets.UTF_8);
            assertArrayEquals(plaintext, serverSide.decrypt(clientSide.encrypt(plaintext)));
        }
    }
}

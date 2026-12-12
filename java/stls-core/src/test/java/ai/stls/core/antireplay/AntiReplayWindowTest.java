package ai.stls.core.antireplay;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;

import java.io.IOException;
import java.net.ServerSocket;
import java.security.SecureRandom;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Java mirror of node/stls-core's tests/anti-replay.smoke.ts (checks
 * AR01-AR11) and python/stls-core's test_stls_core_anti_replay.py.
 *
 * The Redis cases spawn and tear down their own disposable
 * {@code redis-server} process on an ephemeral port, same self-contained
 * philosophy as {@link ai.stls.core.session.RedisSessionCacheTest} —
 * skips at class-init time (via assumption) if {@code redis-server}
 * isn't on PATH, rather than failing the whole run.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class AntiReplayWindowTest {

    private static final SecureRandom RANDOM = new SecureRandom();

    private Process redisProcess;
    private int redisPort;

    private static byte[] freshIv() {
        byte[] iv = new byte[12];
        RANDOM.nextBytes(iv);
        return iv;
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
        Assumptions.assumeTrue(redisServerBinaryAvailable(), "redis-server not found on PATH — skipping Redis cases");
        redisPort = findFreePort();
        redisProcess = new ProcessBuilder(
                "redis-server", "--port", String.valueOf(redisPort),
                "--save", "", "--appendonly", "no", "--daemonize", "no")
                .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .redirectError(ProcessBuilder.Redirect.DISCARD)
                .start();

        for (int attempt = 0; attempt < 50; attempt++) {
            try (RedisAntiReplayWindow probe = connect("probe-" + UUID.randomUUID())) {
                probe.checkAndMark("ping", freshIv()).join();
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

    private RedisAntiReplayWindow connect(String prefix) {
        return RedisAntiReplayWindow.connect(RedisAntiReplayWindowOptions.of()
                .withUrl("redis://localhost:" + redisPort)
                .withPrefix(prefix)
                .withWindowSeconds(300));
    }

    // ── In-memory ─────────────────────────────────────────────────────

    @Test
    void inMemoryAcceptsFirstDeliveryAndRejectsReplay() {
        InMemoryAntiReplayWindow window = new InMemoryAntiReplayWindow(300, 1000);
        byte[] iv = freshIv();
        assertTrue(window.checkAndMark("session-a", iv).join());
        assertFalse(window.checkAndMark("session-a", iv).join()); // exact replay
    }

    @Test
    void inMemoryFreshIvOnSameSessionIsAccepted() {
        InMemoryAntiReplayWindow window = new InMemoryAntiReplayWindow(300, 1000);
        assertTrue(window.checkAndMark("session-a", freshIv()).join());
        assertTrue(window.checkAndMark("session-a", freshIv()).join()); // different IV, same session
    }

    @Test
    void inMemorySameIvOnDifferentSessionsIsIndependent() {
        InMemoryAntiReplayWindow window = new InMemoryAntiReplayWindow(300, 1000);
        byte[] iv = freshIv();
        assertTrue(window.checkAndMark("session-a", iv).join());
        assertTrue(window.checkAndMark("session-b", iv).join()); // same IV bytes, different session
    }

    @Test
    void inMemoryExpiresAfterWindow() throws InterruptedException {
        InMemoryAntiReplayWindow window = new InMemoryAntiReplayWindow(1, 1000); // 1 second window
        byte[] iv = freshIv();
        assertTrue(window.checkAndMark("session-a", iv).join());
        Thread.sleep(1100);
        assertTrue(window.checkAndMark("session-a", iv).join()); // window elapsed, accepted again
    }

    @Test
    void inMemoryEvictsOldestAtCapacity() {
        InMemoryAntiReplayWindow window = new InMemoryAntiReplayWindow(300, 2);
        byte[] iv1 = freshIv();
        byte[] iv2 = freshIv();
        byte[] iv3 = freshIv();
        assertTrue(window.checkAndMark("s", iv1).join());
        assertTrue(window.checkAndMark("s", iv2).join());
        assertTrue(window.checkAndMark("s", iv3).join()); // evicts iv1's entry
        assertEquals(2, window.size());
        assertTrue(window.checkAndMark("s", iv1).join()); // iv1 was evicted, accepted again
    }

    @Test
    void inMemoryConstructorRejectsNonPositiveWindowSeconds() {
        assertThrows(IllegalArgumentException.class, () -> new InMemoryAntiReplayWindow(0, 1000));
        assertThrows(IllegalArgumentException.class, () -> new InMemoryAntiReplayWindow(-1, 1000));
    }

    @Test
    void inMemoryConstructorRejectsNonPositiveMaxSize() {
        assertThrows(IllegalArgumentException.class, () -> new InMemoryAntiReplayWindow(300, 0));
        assertThrows(IllegalArgumentException.class, () -> new InMemoryAntiReplayWindow(300, -1));
    }

    // ── Redis ──────────────────────────────────────────────────────────

    @Test
    void redisAcceptsFirstDeliveryAndRejectsReplay() {
        try (RedisAntiReplayWindow window = connect("ar-" + UUID.randomUUID())) {
            byte[] iv = freshIv();
            assertTrue(window.checkAndMark("session-a", iv).join());
            assertFalse(window.checkAndMark("session-a", iv).join());
        }
    }

    @Test
    void redisFreshIvOnSameSessionIsAccepted() {
        try (RedisAntiReplayWindow window = connect("ar-" + UUID.randomUUID())) {
            assertTrue(window.checkAndMark("session-a", freshIv()).join());
            assertTrue(window.checkAndMark("session-a", freshIv()).join());
        }
    }

    @Test
    void redisTwoReplicasShareStateViaTheSameRedis() {
        String prefix = "ar-" + UUID.randomUUID();
        try (RedisAntiReplayWindow replicaA = connect(prefix);
             RedisAntiReplayWindow replicaB = connect(prefix)) {
            byte[] iv = freshIv();
            assertTrue(replicaA.checkAndMark("session-shared", iv).join());
            // replicaB sees the mark replicaA made, even though it never
            // called checkAndMark with this IV itself — proves a replay
            // landing on a DIFFERENT replica than the one that saw the
            // original message is still caught.
            assertFalse(replicaB.checkAndMark("session-shared", iv).join());
        }
    }

    @Test
    void redisConstructorRejectsNonPositiveWindowSeconds() {
        assertThrows(IllegalArgumentException.class, () -> RedisAntiReplayWindow.connect(
                RedisAntiReplayWindowOptions.of().withUrl("redis://localhost:" + redisPort).withWindowSeconds(0)));
    }
}

package ai.stls.core.providers.arqit;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;

import java.io.IOException;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Java mirror of the RedisArqitKeyStore behavior documented in
 * python/stls-core's {@code stls_core_providers_keystore.py}. Like
 * {@code RedisKeyCacheTest}/{@code RedisSessionCacheTest}, spawns and
 * tears down its own disposable {@code redis-server} process on an
 * ephemeral port — self-contained, skips via assumption if no
 * {@code redis-server} binary is on {@code PATH}.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class RedisArqitKeyStoreTest {

    private Process redisProcess;
    private int redisPort;

    private static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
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
        Assumptions.assumeTrue(redisServerBinaryAvailable(), "redis-server not found on PATH — skipping RedisArqitKeyStoreTest");
        redisPort = findFreePort();
        redisProcess = new ProcessBuilder(
                "redis-server", "--port", String.valueOf(redisPort),
                "--save", "", "--appendonly", "no", "--daemonize", "no")
                .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .redirectError(ProcessBuilder.Redirect.DISCARD)
                .start();

        for (int attempt = 0; attempt < 50; attempt++) {
            try (RedisArqitKeyStore probe = connect("probe-" + UUID.randomUUID(), true)) {
                probe.startupSeenKeys();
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

    private RedisArqitKeyStore connect(String namespace, boolean zremOnDeliver) {
        return new RedisArqitKeyStore("redis://localhost:" + redisPort, namespace, 300, 3600, zremOnDeliver);
    }

    @Test
    void addAndGetRoundTrip() {
        try (RedisArqitKeyStore store = connect("t-" + UUID.randomUUID(), false)) {
            store.add("kid-1", bytes("secret"));
            assertArrayEquals(bytes("secret"), store.get("kid-1").orElseThrow());
        }
    }

    @Test
    void getOfUnknownKeyIsEmpty() {
        try (RedisArqitKeyStore store = connect("t-" + UUID.randomUUID(), false)) {
            assertTrue(store.get("never-added").isEmpty());
        }
    }

    @Test
    void getLastReturnsTheMostRecentPendingKey() {
        try (RedisArqitKeyStore store = connect("t-" + UUID.randomUUID(), false)) {
            store.add("kid-1", bytes("one"));
            sleepMillis(10); // ensure a strictly later timestamp score
            store.add("kid-2", bytes("two"));

            ArqitKeyStore.KeyEntry last = store.getLast().orElseThrow();
            assertEquals("kid-2", last.keyId());
            assertArrayEquals(bytes("two"), last.keyBytes());
        }
    }

    @Test
    void markDeliveredWithZremRemovesFromPendingSet() {
        try (RedisArqitKeyStore store = connect("t-" + UUID.randomUUID(), true)) {
            store.add("kid-1", bytes("one"));
            store.markDelivered("kid-1");

            // Still readable (TTL just extended to sessionTtl)...
            assertTrue(store.get("kid-1").isPresent());
            // ...but no longer the "pending" entry startupSeenKeys would report.
            assertTrue(store.startupSeenKeys().isEmpty());
        }
    }

    @Test
    void markDeliveredWithoutZremKeepsItInPendingSet() {
        try (RedisArqitKeyStore store = connect("t-" + UUID.randomUUID(), false)) {
            store.add("kid-1", bytes("one"));
            store.markDelivered("kid-1");
            assertTrue(store.startupSeenKeys().contains("kid-1"));
        }
    }

    @Test
    void removeIsANoOpForServerRoleNamespace() {
        try (RedisArqitKeyStore store = connect("t-" + UUID.randomUUID(), false)) {
            store.add("kid-1", bytes("one"));
            store.remove("kid-1");
            assertTrue(store.get("kid-1").isPresent()); // server role: no-op, see class Javadoc
        }
    }

    @Test
    void removeEvictsForClientRoleNamespace() {
        try (RedisArqitKeyStore store = connect("t-" + UUID.randomUUID(), true)) {
            store.add("kid-1", bytes("one"));
            store.remove("kid-1");
            assertTrue(store.get("kid-1").isEmpty());
        }
    }

    @Test
    void startupSeenKeysReflectsThePendingSet() {
        try (RedisArqitKeyStore store = connect("t-" + UUID.randomUUID(), false)) {
            store.add("kid-1", bytes("one"));
            store.add("kid-2", bytes("two"));

            Set<String> seen = store.startupSeenKeys();
            assertTrue(seen.contains("kid-1"));
            assertTrue(seen.contains("kid-2"));
        }
    }

    @Test
    void waitForNewKeyReturnsImmediatelyWhenAnUnseenKeyIsAlreadyThere() {
        try (RedisArqitKeyStore store = connect("t-" + UUID.randomUUID(), false)) {
            store.add("kid-1", bytes("one"));
            Optional<ArqitKeyStore.KeyEntry> result = store.waitForNewKey(Set.of(), 5.0);
            assertTrue(result.isPresent());
            assertEquals("kid-1", result.get().keyId());
        }
    }

    @Test
    void waitForNewKeySkipsAlreadySeenKeys() {
        try (RedisArqitKeyStore store = connect("t-" + UUID.randomUUID(), false)) {
            store.add("kid-1", bytes("one"));
            Optional<ArqitKeyStore.KeyEntry> result = store.waitForNewKey(Set.of("kid-1"), 0.5);
            assertTrue(result.isEmpty());
        }
    }

    @Test
    void ownerLockMutualExclusionAcrossTwoNodes() {
        String namespace = "lock-" + UUID.randomUUID();
        try (RedisArqitKeyStore a = connect(namespace, false);
             RedisArqitKeyStore b = connect(namespace, false)) {
            assertTrue(a.tryAcquireOwnerLock("owner-a", 30).isEmpty());

            Optional<String> conflict = b.tryAcquireOwnerLock("owner-b", 30);
            assertTrue(conflict.isPresent());
            assertEquals("owner-a", conflict.get());

            a.releaseOwnerLock("owner-a");
            assertTrue(b.tryAcquireOwnerLock("owner-b", 30).isEmpty());
        }
    }

    @Test
    void releaseOwnerLockHeldByAnotherOwnerIsANoOp() {
        String namespace = "lock-" + UUID.randomUUID();
        try (RedisArqitKeyStore a = connect(namespace, false);
             RedisArqitKeyStore b = connect(namespace, false)) {
            a.tryAcquireOwnerLock("owner-a", 30);
            b.releaseOwnerLock("owner-b"); // not the holder: must not release it

            assertTrue(b.tryAcquireOwnerLock("owner-c", 30).isPresent());
        }
    }

    @Test
    void renewOwnerLockOnlyRefreshesAnExistingLock() {
        String namespace = "lock-" + UUID.randomUUID();
        try (RedisArqitKeyStore a = connect(namespace, false)) {
            a.tryAcquireOwnerLock("owner-a", 30);
            a.renewOwnerLock("owner-a", 30); // must not throw
        }
    }

    private static void sleepMillis(long ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            throw new RuntimeException(e);
        }
    }
}

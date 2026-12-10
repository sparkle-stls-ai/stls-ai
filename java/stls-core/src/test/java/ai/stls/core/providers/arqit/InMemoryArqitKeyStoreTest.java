package ai.stls.core.providers.arqit;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for {@link InMemoryArqitKeyStore}, mirroring the behavior
 * documented in python/stls-core's {@code stls_core_providers_keystore.py}.
 */
class InMemoryArqitKeyStoreTest {

    private static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    @Test
    void addAndGetRoundTrip() {
        InMemoryArqitKeyStore store = new InMemoryArqitKeyStore();
        store.add("kid-1", bytes("secret"));
        assertArrayEquals(bytes("secret"), store.get("kid-1").orElseThrow());
    }

    @Test
    void getOfUnknownKeyIsEmpty() {
        InMemoryArqitKeyStore store = new InMemoryArqitKeyStore();
        assertTrue(store.get("never-added").isEmpty());
    }

    @Test
    void getLastReturnsTheMostRecentlyAddedKey() {
        InMemoryArqitKeyStore store = new InMemoryArqitKeyStore();
        store.add("kid-1", bytes("one"));
        store.add("kid-2", bytes("two"));

        ArqitKeyStore.KeyEntry last = store.getLast().orElseThrow();
        assertEquals("kid-2", last.keyId());
        assertArrayEquals(bytes("two"), last.keyBytes());
    }

    @Test
    void getLastIsEmptyWhenNothingAdded() {
        assertTrue(new InMemoryArqitKeyStore().getLast().isEmpty());
    }

    @Test
    void removeEvictsTheKeyAndClearsLastIfItWasLast() {
        InMemoryArqitKeyStore store = new InMemoryArqitKeyStore();
        store.add("kid-1", bytes("one"));
        store.remove("kid-1");

        assertTrue(store.get("kid-1").isEmpty());
        assertTrue(store.getLast().isEmpty());
    }

    @Test
    void startupSeenKeysIsAlwaysEmpty() {
        InMemoryArqitKeyStore store = new InMemoryArqitKeyStore();
        store.add("kid-1", bytes("one"));
        assertTrue(store.startupSeenKeys().isEmpty());
    }

    @Test
    void waitForNewKeyReturnsImmediatelyWhenAnUnseenKeyIsAlreadyThere() {
        InMemoryArqitKeyStore store = new InMemoryArqitKeyStore();
        store.add("kid-1", bytes("one"));

        Optional<ArqitKeyStore.KeyEntry> result = store.waitForNewKey(Set.of(), 5.0);
        assertTrue(result.isPresent());
        assertEquals("kid-1", result.get().keyId());
    }

    @Test
    void waitForNewKeySkipsAlreadySeenKeys() {
        InMemoryArqitKeyStore store = new InMemoryArqitKeyStore();
        store.add("kid-1", bytes("one"));

        Optional<ArqitKeyStore.KeyEntry> result = store.waitForNewKey(Set.of("kid-1"), 0.5);
        assertTrue(result.isEmpty());
    }

    @Test
    void waitForNewKeyUnblocksAssoonAsAMatchingKeyArrives() {
        InMemoryArqitKeyStore store = new InMemoryArqitKeyStore();
        CompletableFuture<Optional<ArqitKeyStore.KeyEntry>> waiting =
                CompletableFuture.supplyAsync(() -> store.waitForNewKey(Set.of(), 5.0));

        store.add("kid-later", bytes("delayed"));

        Optional<ArqitKeyStore.KeyEntry> result = waiting.join();
        assertTrue(result.isPresent());
        assertEquals("kid-later", result.get().keyId());
    }

    @Test
    void ownerLockDefaultsAlwaysSucceedAndAreNoOps() {
        InMemoryArqitKeyStore store = new InMemoryArqitKeyStore();
        assertTrue(store.tryAcquireOwnerLock("owner-a", 60).isEmpty());
        assertTrue(store.tryAcquireOwnerLock("owner-b", 60).isEmpty()); // no conflict: in-memory has no cross-process sharing
        store.renewOwnerLock("owner-a", 60);
        store.releaseOwnerLock("owner-a");
    }

    @Test
    void markDeliveredIsANoOp() {
        InMemoryArqitKeyStore store = new InMemoryArqitKeyStore();
        store.add("kid-1", bytes("one"));
        store.markDelivered("kid-1"); // must not throw, must not change retrievability
        assertArrayEquals(bytes("one"), store.get("kid-1").orElseThrow());
    }
}

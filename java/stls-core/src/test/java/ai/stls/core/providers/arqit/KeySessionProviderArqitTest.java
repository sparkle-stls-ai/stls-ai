package ai.stls.core.providers.arqit;

import ai.stls.core.providers.KeySessionProviderType;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Unit tests for {@link KeySessionProviderArqit}, using
 * {@link InMemoryArqitKeyStore} — no real Arqit cloud or Redis needed,
 * since this class's own waiting/claiming/pinning logic is entirely
 * key-store-agnostic. Port of the equivalent behaviors exercised in
 * python/stls-core's {@code KeySessionProviderArqitPy}.
 */
class KeySessionProviderArqitTest {

    private static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    @Test
    void getSessionTypeReturnsWhatWasPassedIn() {
        var provider = new KeySessionProviderArqit(KeySessionProviderType.CLIENT, new InMemoryArqitKeyStore(), null);
        assertEquals(KeySessionProviderType.CLIENT, provider.getSessionType());
    }

    @Test
    void getPeerIdentityReturnsWhatWasPassedIn() {
        var provider = new KeySessionProviderArqit(KeySessionProviderType.SERVER, new InMemoryArqitKeyStore(), "10.0.0.1");
        assertEquals("10.0.0.1", provider.getPeerIdentity());
    }

    @Test
    void setSessionKeyIdentifierPinsItForEveryFutureCall() {
        var store = new InMemoryArqitKeyStore();
        var provider = new KeySessionProviderArqit(KeySessionProviderType.CLIENT, store, null);

        provider.setSessionKeyIdentifier("pinned-kid");

        assertEquals("pinned-kid", provider.getSessionKeyIdentifier(null).join());
        assertEquals("pinned-kid", provider.getSessionKeyIdentifier(null).join()); // callable repeatedly
        assertEquals("pinned-kid", provider.getSessionKeyIdentifier("some-other-hint").join()); // pin wins over any hint
    }

    @Test
    void getSessionKeyIdentifierAutoResolvesAFreshKeyWithoutPinningIt() {
        var store = new InMemoryArqitKeyStore();
        store.add("kid-1", bytes("one"));
        var provider = new KeySessionProviderArqit(KeySessionProviderType.CLIENT, store, null);

        String resolved = provider.getSessionKeyIdentifier(null).join();
        assertEquals("kid-1", resolved);
    }

    @Test
    void getSessionKeyIdentifierServesANewKeyOnEachCallOnTheServerSide() {
        var store = new InMemoryArqitKeyStore();
        var provider = new KeySessionProviderArqit(KeySessionProviderType.SERVER, store, null);

        store.add("kid-1", bytes("one"));
        String first = provider.getSessionKeyIdentifier(null).join();
        assertEquals("kid-1", first);

        store.add("kid-2", bytes("two"));
        String second = provider.getSessionKeyIdentifier(null).join();
        assertEquals("kid-2", second);
        assertNotEquals(first, second); // never re-delivers an already-claimed kid
    }

    @Test
    void getSessionKeyIdentifierWithHintWaitsForThatExactKid() {
        var store = new InMemoryArqitKeyStore();
        var provider = new KeySessionProviderArqit(KeySessionProviderType.CLIENT, store, null);

        CompletableFuture<String> waiting = provider.getSessionKeyIdentifier("hint-kid");
        store.add("hint-kid", bytes("delayed"));

        assertEquals("hint-kid", waiting.join());
    }

    // The 30s timeout path itself (ArqitKeyTimeoutException, via
    // CompletionException) isn't exercised here: the wait duration
    // isn't configurable from this class's public API, and a real
    // 30s-long unit test isn't worth the cost. The underlying
    // not-found/not-yet-available behavior it depends on IS covered,
    // fast, in InMemoryArqitKeyStoreTest's
    // waitForNewKeySkipsAlreadySeenKeys.

    @Test
    void getSessionKeyDataReturnsTheStoredBytes() {
        var store = new InMemoryArqitKeyStore();
        store.add("kid-1", bytes("payload"));
        var provider = new KeySessionProviderArqit(KeySessionProviderType.CLIENT, store, null);

        assertArrayEquals(bytes("payload"), provider.getSessionKeyData("kid-1").join());
    }

    @Test
    void getSessionKeyDataFallsBackToLastResolvedKeyWhenDirectLookupMisses() {
        var store = new InMemoryArqitKeyStore();
        store.add("kid-1", bytes("payload"));
        var provider = new KeySessionProviderArqit(KeySessionProviderType.CLIENT, store, null);

        provider.getSessionKeyIdentifier(null).join(); // resolves and remembers kid-1

        // A caller asking by some OTHER identifier (e.g. a session id it
        // knows instead of the Arqit kid) still gets kid-1's data back.
        assertArrayEquals(bytes("payload"), provider.getSessionKeyData("some-unrelated-session-id").join());
    }

    @Test
    void getSessionKeyDataThrowsWhenNothingMatchesAndNothingWasEverResolved() {
        var store = new InMemoryArqitKeyStore();
        var provider = new KeySessionProviderArqit(KeySessionProviderType.CLIENT, store, null);

        CompletionException exception = assertThrows(CompletionException.class,
                () -> provider.getSessionKeyData("never-existed").join());
        assertEquals(java.util.NoSuchElementException.class, exception.getCause().getClass());
    }

    @Test
    void releaseSessionKeyDataEvictsFromTheUnderlyingStore() {
        var store = new InMemoryArqitKeyStore();
        store.add("kid-1", bytes("payload"));
        var provider = new KeySessionProviderArqit(KeySessionProviderType.CLIENT, store, null);

        provider.releaseSessionKeyData("kid-1");
        assertEquals(true, store.get("kid-1").isEmpty());
    }

    @Test
    void startupSeenKeysPrePopulatesTheDeliveredSet() {
        var store = new InMemoryArqitKeyStore();
        // InMemoryArqitKeyStore.startupSeenKeys() is always empty, so
        // this only confirms the constructor calls it without error —
        // the meaningful case (non-empty pre-population) is exercised
        // against the real backend in RedisArqitKeyStoreTest's
        // startupSeenKeysReflectsThePendingSet.
        var provider = new KeySessionProviderArqit(KeySessionProviderType.SERVER, store, null);
        store.add("kid-1", bytes("one"));
        assertEquals("kid-1", provider.getSessionKeyIdentifier(null).join());
    }
}

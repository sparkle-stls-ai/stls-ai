package ai.stls.core.providers.arqit;

import java.util.Optional;
import java.util.Set;

/**
 * Common interface for the Arqit SKA-Platform™ key store. Concrete
 * implementations: {@link InMemoryArqitKeyStore}, {@link RedisArqitKeyStore}.
 * Selected via {@link ArqitKeyStoreFactory#build}.
 *
 * <p>Port of {@code ArqitKeyStoreBase} in python/stls-core's
 * {@code stls_core_providers_keystore.py}. Deliberately a plain,
 * blocking interface (not {@code CompletableFuture}-based, unlike most
 * of this port): every method here is a quick, bounded operation except
 * {@link #waitForNewKey}, which polls for up to its timeout — exactly
 * like the Python original, which is also fully synchronous and relies
 * on its own caller ({@code KeySessionProviderArqitPy}, ported here as
 * {@link KeySessionProviderArqit}) to run it off the async call path via
 * an executor. Mirroring that split here keeps this interface simple
 * and directly testable, with the executor hop living in the one place
 * that actually needs to bridge to {@code CompletableFuture}.
 */
public interface ArqitKeyStore {

    /** A key and the identifier it was stored under. */
    record KeyEntry(String keyId, byte[] keyBytes) {
    }

    /** Adds a key just received from the SKA-Platform. */
    void add(String keyId, byte[] keyBytes);

    /** Returns the key's bytes given its {@code keyId}, or empty if absent. */
    Optional<byte[]> get(String keyId);

    /** Returns the last added key, or empty if none. */
    Optional<KeyEntry> getLast();

    /**
     * Returns the kids to be considered "already seen" at the time the
     * provider starts up (server-role restart recovery — see
     * {@link RedisArqitKeyStore}'s Javadoc). {@link InMemoryArqitKeyStore}
     * always returns an empty set (no persistence).
     */
    Set<String> startupSeenKeys();

    /**
     * Blocks until a key with a {@code keyId} not in {@code seenKeyIds}
     * is available, or {@code timeoutSeconds} elapses. Used by
     * long-running server providers to obtain a fresh key for each new
     * handshake round, without reusing a key already delivered to a
     * previous session.
     */
    Optional<KeyEntry> waitForNewKey(Set<String> seenKeyIds, double timeoutSeconds);

    /**
     * Marks a key as delivered (used in a handshake). The backend may
     * use this to extend the key's TTL and/or remove it from a pending
     * queue.
     */
    void markDelivered(String keyId);

    /** Evicts a key when the session using it ends. */
    void remove(String keyId);

    /**
     * Cheap safety net (NOT leader election) against two independent
     * owner processes authenticating the SAME Arqit device at once —
     * confirmed directly against the real Arqit cloud (see
     * python/stls-core issue #38) to lock the device out entirely,
     * requiring a manual deregister/re-register to recover.
     *
     * <p>Default (used as-is by {@link InMemoryArqitKeyStore}): always
     * succeeds — an in-process store has no cross-process sharing to
     * protect. Overridden by {@link RedisArqitKeyStore}, the only
     * backend where two independent owners can actually collide.
     *
     * @return {@link Optional#empty()} on success. On failure, the
     *   current holder's {@code ownerId} (unlike the Python original,
     *   which returns {@code None} for success and the holder's id
     *   otherwise — {@code Optional.empty()} plays the same "success"
     *   role here, more idiomatically).
     */
    default Optional<String> tryAcquireOwnerLock(String ownerId, int ttlSeconds) {
        return Optional.empty();
    }

    /** Extends the owner lock's TTL. No-op by default; see {@link #tryAcquireOwnerLock}. */
    default void renewOwnerLock(String ownerId, int ttlSeconds) {
    }

    /** Releases the owner lock. No-op by default; see {@link #tryAcquireOwnerLock}. */
    default void releaseOwnerLock(String ownerId) {
    }
}

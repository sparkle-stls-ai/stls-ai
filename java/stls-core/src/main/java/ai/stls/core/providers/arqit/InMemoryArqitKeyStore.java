package ai.stls.core.providers.arqit;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Thread-safe in-process {@link ArqitKeyStore}. Suited for development,
 * testing, and single-instance deployment — does not survive a process
 * restart nor a multi-instance scale-out. Port of
 * {@code InMemoryArqitKeyStore} in python/stls-core's
 * {@code stls_core_providers_keystore.py}.
 */
public final class InMemoryArqitKeyStore implements ArqitKeyStore {

    private final Object lock = new Object();
    private final Map<String, byte[]> keys = new LinkedHashMap<>();
    private String lastKeyId;

    @Override
    public void add(String keyId, byte[] keyBytes) {
        synchronized (lock) {
            keys.put(keyId, keyBytes);
            lastKeyId = keyId;
        }
    }

    @Override
    public Optional<byte[]> get(String keyId) {
        synchronized (lock) {
            return Optional.ofNullable(keys.get(keyId));
        }
    }

    @Override
    public Optional<KeyEntry> getLast() {
        synchronized (lock) {
            if (lastKeyId == null) {
                return Optional.empty();
            }
            return Optional.of(new KeyEntry(lastKeyId, keys.get(lastKeyId)));
        }
    }

    @Override
    public void markDelivered(String keyId) {
        // In-memory needs no TTL update — no-op.
    }

    @Override
    public void remove(String keyId) {
        synchronized (lock) {
            keys.remove(keyId);
            if (keyId.equals(lastKeyId)) {
                lastKeyId = null;
            }
        }
    }

    @Override
    public Set<String> startupSeenKeys() {
        return Set.of();
    }

    @Override
    public Optional<KeyEntry> waitForNewKey(Set<String> seenKeyIds, double timeoutSeconds) {
        long deadline = System.nanoTime() + (long) (timeoutSeconds * 1_000_000_000L);
        while (System.nanoTime() < deadline) {
            synchronized (lock) {
                if (lastKeyId != null && !seenKeyIds.contains(lastKeyId)) {
                    return Optional.of(new KeyEntry(lastKeyId, keys.get(lastKeyId)));
                }
            }
            sleepQuietly(200);
        }
        return Optional.empty();
    }

    private static void sleepQuietly(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}

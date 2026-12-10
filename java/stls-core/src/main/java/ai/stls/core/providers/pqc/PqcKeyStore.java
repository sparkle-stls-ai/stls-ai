package ai.stls.core.providers.pqc;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * In-memory store for session keys derived via the hybrid KEM.
 *
 * Port of PQCKeyStore in python/stls-core and node/stls-core
 * (providers/pqc.ts). {@code ConcurrentHashMap}-backed, unlike Node's
 * plain {@code Map} — same reasoning as {@code InMemorySessionCache}:
 * a Spring Boot deployment is genuinely multi-threaded.
 */
public final class PqcKeyStore {

    private final Map<String, byte[]> keys = new ConcurrentHashMap<>();

    public void put(String kid, byte[] keyBytes) {
        keys.put(kid, keyBytes);
    }

    public byte[] get(String kid) {
        return keys.get(kid);
    }

    public boolean remove(String kid) {
        return keys.remove(kid) != null;
    }

    public int size() {
        return keys.size();
    }
}

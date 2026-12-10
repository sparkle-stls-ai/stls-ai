package ai.stls.core.auth;

import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;

/**
 * Port of ApiKeyLoader in python/stls-core and node/stls-core
 * (auth/loaders.ts).
 */
public interface ApiKeyLoader {

    /**
     * Loads all available KeyRecords. Must resolve to an empty list (not
     * fail) if the source is temporarily unavailable.
     */
    CompletableFuture<List<KeyRecord>> loadAll();

    /** Loads a single KeyRecord by keyId (SHA-256 hex). */
    CompletableFuture<Optional<KeyRecord>> loadOne(String keyId);

    CompletableFuture<Void> close();
}

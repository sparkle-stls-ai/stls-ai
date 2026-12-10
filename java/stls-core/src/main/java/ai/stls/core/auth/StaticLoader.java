package ai.stls.core.auth;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;

/**
 * In-memory loader: keys are passed directly to the constructor. Port of
 * StaticLoader in python/stls-core and node/stls-core (auth/loaders.ts).
 */
public final class StaticLoader implements ApiKeyLoader {

    private final Map<String, KeyRecord> store = new LinkedHashMap<>();

    public StaticLoader(List<KeyRecord> records) {
        for (KeyRecord record : records) {
            store.put(record.keyId(), record);
        }
    }

    public StaticLoader() {
        this(List.of());
    }

    /** Builds the loader from {rawKey: props}. The plaintext is hashed and discarded. */
    public static StaticLoader fromPlaintext(Map<String, StaticKeyProps> keys) {
        List<KeyRecord> records = new ArrayList<>();
        for (Map.Entry<String, StaticKeyProps> entry : keys.entrySet()) {
            StaticKeyProps props = entry.getValue();
            KeyRecord record = KeyRecord.of(
                            ApiKeyCrypto.hashKey(entry.getKey()),
                            props.clientId() != null ? props.clientId() : "unknown")
                    .withScopes(props.scopes() != null ? props.scopes() : List.of())
                    .withEndpoints(props.endpoints() != null ? props.endpoints() : List.of())
                    .withDescription(props.description() != null ? props.description() : "")
                    .withMetadata(props.metadata() != null ? props.metadata() : Map.of());
            records.add(record);
        }
        return new StaticLoader(records);
    }

    /** Migrates keys from an existing {@link AuthConfig} (apiKeys/bearerTokens) to the new system. */
    public static StaticLoader fromAuthConfig(AuthConfig authConfig) {
        List<KeyRecord> records = new ArrayList<>();

        for (String rawKey : authConfig.apiKeys()) {
            if (rawKey == null || rawKey.isEmpty()) {
                continue;
            }
            records.add(KeyRecord.of(ApiKeyCrypto.hashKey(rawKey), "legacy-api-key")
                    .withScopes(List.of("secure-a2a"))
                    .withDescription("Migrated from AuthConfig.apiKeys"));
        }

        for (String token : authConfig.bearerTokens()) {
            if (token == null || token.isEmpty()) {
                continue;
            }
            records.add(KeyRecord.of(ApiKeyCrypto.hashKey(token), "legacy-bearer")
                    .withScopes(List.of("secure-a2a"))
                    .withDescription("Migrated from AuthConfig.bearerTokens"));
        }

        return new StaticLoader(records);
    }

    @Override
    public CompletableFuture<List<KeyRecord>> loadAll() {
        return CompletableFuture.completedFuture(List.copyOf(store.values()));
    }

    @Override
    public CompletableFuture<Optional<KeyRecord>> loadOne(String keyId) {
        return CompletableFuture.completedFuture(Optional.ofNullable(store.get(keyId)));
    }

    /** Adds or updates a record at runtime (handy in tests). */
    public void add(KeyRecord record) {
        store.put(record.keyId(), record);
    }

    /** Removes a record at runtime. */
    public void remove(String keyId) {
        store.remove(keyId);
    }

    public int size() {
        return store.size();
    }

    @Override
    public CompletableFuture<Void> close() {
        return CompletableFuture.completedFuture(null);
    }
}

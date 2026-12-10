package ai.stls.core.auth;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Java mirror of the A12-A13 StaticLoader cases in python/stls-core's
 * test_stls_core_auth.py.
 */
class StaticLoaderTest {

    private KeyRecord sampleRecord() {
        return KeyRecord.of(ApiKeyCrypto.hashKey("stls_test_key_abc123"), "test-client")
                .withScopes(List.of("secure-stls"));
    }

    @Test
    void loadAllReturnsConfiguredRecords() {
        KeyRecord record = sampleRecord();
        StaticLoader loader = new StaticLoader(List.of(record));
        List<KeyRecord> records = loader.loadAll().join();
        assertEquals(1, records.size());
        assertEquals(record.keyId(), records.get(0).keyId());
        assertEquals(record.clientId(), records.get(0).clientId());
    }

    @Test
    void loadOneHit() {
        KeyRecord record = sampleRecord();
        StaticLoader loader = new StaticLoader(List.of(record));
        Optional<KeyRecord> result = loader.loadOne(record.keyId()).join();
        assertTrue(result.isPresent());
        assertEquals(record.keyId(), result.get().keyId());
    }

    @Test
    void loadOneMiss() {
        StaticLoader loader = new StaticLoader(List.of(sampleRecord()));
        Optional<KeyRecord> result = loader.loadOne("non-esiste-key-id-xxxxxxxx").join();
        assertTrue(result.isEmpty());
    }

    @Test
    void fromPlaintextHashesTheRawKey() {
        StaticLoader loader = StaticLoader.fromPlaintext(Map.of(
                "raw-key-1", StaticKeyProps.of().withClientId("agent-weather").withScopes(List.of("secure-a2a"))));

        Optional<KeyRecord> result = loader.loadOne(ApiKeyCrypto.hashKey("raw-key-1")).join();
        assertTrue(result.isPresent());
        assertEquals("agent-weather", result.get().clientId());
        assertEquals(List.of("secure-a2a"), result.get().scopes());
    }

    @Test
    void fromAuthConfigMigratesApiKeysAndBearerTokens() {
        AuthConfig authConfig = new AuthConfig(java.util.Set.of("tok-1"), java.util.Set.of("key-1"), null);
        StaticLoader loader = StaticLoader.fromAuthConfig(authConfig);
        assertEquals(2, loader.size());
        assertTrue(loader.loadOne(ApiKeyCrypto.hashKey("key-1")).join().isPresent());
        assertTrue(loader.loadOne(ApiKeyCrypto.hashKey("tok-1")).join().isPresent());
    }

    @Test
    void addAndRemoveAtRuntime() {
        StaticLoader loader = new StaticLoader();
        KeyRecord record = sampleRecord();
        loader.add(record);
        assertEquals(1, loader.size());
        loader.remove(record.keyId());
        assertEquals(0, loader.size());
    }
}

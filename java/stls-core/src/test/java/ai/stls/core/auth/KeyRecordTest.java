package ai.stls.core.auth;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Java mirror of the A06-A09 KeyRecord cases in python/stls-core's
 * test_stls_core_auth.py.
 */
class KeyRecordTest {

    private KeyRecord makeRecord() {
        return KeyRecord.of(ApiKeyCrypto.hashKey("stls_test_key_abc123"), "test-client")
                .withScopes(List.of("secure-stls"))
                .withEndpoints(List.of());
    }

    @Test
    void notExpiredWhenExpiryInTheFuture() {
        KeyRecord record = makeRecord().withExpiresAt(Instant.now().plusSeconds(86_400));
        assertFalse(record.isExpired());
    }

    @Test
    void expiredWhenExpiryInThePast() {
        KeyRecord record = makeRecord().withExpiresAt(Instant.now().minusSeconds(1));
        assertTrue(record.isExpired());
    }

    @Test
    void neverExpiredWhenNoExpiry() {
        KeyRecord record = makeRecord().withExpiresAt(null);
        assertFalse(record.isExpired());
    }

    @Test
    void endpointWildcardWhenEmptyList() {
        KeyRecord record = makeRecord().withEndpoints(List.of());
        assertTrue(record.allowsEndpoint("/secure-a2a"));
        assertTrue(record.allowsEndpoint("/qualsiasi/path"));
    }

    @Test
    void endpointExactMatch() {
        KeyRecord record = makeRecord().withEndpoints(List.of("/secure-a2a"));
        assertTrue(record.allowsEndpoint("/secure-a2a"));
    }

    @Test
    void endpointPrefixMatch() {
        KeyRecord record = makeRecord().withEndpoints(List.of("/secure-a2a"));
        assertTrue(record.allowsEndpoint("/secure-a2a/stream"));
    }

    @Test
    void endpointNoMatch() {
        KeyRecord record = makeRecord().withEndpoints(List.of("/secure-a2a"));
        assertFalse(record.allowsEndpoint("/altro-path"));
    }

    @Test
    void scopeWildcard() {
        KeyRecord record = makeRecord().withScopes(List.of("*"));
        assertTrue(record.hasScope("qualsiasi"));
        assertTrue(record.hasScope("secure-stls"));
    }

    @Test
    void scopeMatch() {
        KeyRecord record = makeRecord().withScopes(List.of("secure-stls", "admin"));
        assertTrue(record.hasScope("secure-stls"));
        assertTrue(record.hasScope("admin"));
    }

    @Test
    void scopeNoMatch() {
        KeyRecord record = makeRecord().withScopes(List.of("secure-stls"));
        assertFalse(record.hasScope("admin"));
    }

    @Test
    void toDictFromDictRoundTrip() {
        KeyRecord original = makeRecord()
                .withExpiresAt(Instant.now().plusSeconds(3600))
                .withDescription("a test key")
                .withMetadata(Map.of("team", "qa"));

        Map<String, Object> dict = original.toDict();
        KeyRecord restored = KeyRecord.fromDict(dict);

        assertEquals(original.keyId(), restored.keyId());
        assertEquals(original.clientId(), restored.clientId());
        assertEquals(original.scopes(), restored.scopes());
        assertEquals(original.endpoints(), restored.endpoints());
        assertEquals(original.description(), restored.description());
        assertEquals(original.metadata(), restored.metadata());
        assertEquals(original.expiresAt().getEpochSecond(), restored.expiresAt().getEpochSecond());
    }

    @Test
    void toDictFromDictRoundTripWithNoExpiry() {
        KeyRecord original = makeRecord().withExpiresAt(null);
        KeyRecord restored = KeyRecord.fromDict(original.toDict());
        assertEquals(null, restored.expiresAt());
    }

    @Test
    void fromDictAcceptsPythonStyleOffsetTimestamp() {
        // Python's datetime.isoformat() emits "+00:00", not "Z".
        String offsetForm = OffsetDateTime.now(ZoneOffset.UTC).format(java.time.format.DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSSSSSxxx"));
        Map<String, Object> dict = new java.util.LinkedHashMap<>();
        dict.put("key_id", "kid");
        dict.put("client_id", "cid");
        dict.put("expires_at", offsetForm);
        dict.put("created_at", offsetForm);

        KeyRecord restored = KeyRecord.fromDict(dict);
        assertTrue(restored.expiresAt() != null);
    }
}

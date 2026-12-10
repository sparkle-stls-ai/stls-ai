package ai.stls.core.auth;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Java mirror of the A01-A05 ApiKeyCrypto cases in python/stls-core's
 * test_stls_core_auth.py.
 */
class ApiKeyCryptoTest {

    @Test
    void hashKeyProducesSha256HexDigest() {
        String digest = ApiKeyCrypto.hashKey("stls_test_key");
        assertEquals(64, digest.length());
        assertTrue(digest.chars().allMatch(c -> "0123456789abcdef".indexOf(c) >= 0));
    }

    @Test
    void hashKeyIsDeterministic() {
        assertEquals(ApiKeyCrypto.hashKey("same_key"), ApiKeyCrypto.hashKey("same_key"));
    }

    @Test
    void hashKeyOfDifferentInputsDiffer() {
        assertNotEquals(ApiKeyCrypto.hashKey("key_A"), ApiKeyCrypto.hashKey("key_B"));
    }

    @Test
    void constantTimeEqual() {
        assertTrue(ApiKeyCrypto.constantTimeEqual("abc", "abc"));
        assertFalse(ApiKeyCrypto.constantTimeEqual("abc", "xyz"));
        assertTrue(ApiKeyCrypto.constantTimeEqual("", ""));
        assertFalse(ApiKeyCrypto.constantTimeEqual("a", ""));
    }

    @Test
    void generateApiKeyWithPrefix() {
        ApiKeyCrypto.GeneratedApiKey generated = ApiKeyCrypto.generateApiKey("stls");
        assertTrue(generated.rawKey().startsWith("stls_"));
        assertTrue(generated.rawKey().length() > 10);
        assertEquals(ApiKeyCrypto.hashKey(generated.rawKey()), generated.keyId());
        assertEquals(64, generated.keyId().length());
    }

    @Test
    void generateApiKeyProducesDistinctKeysEachCall() {
        ApiKeyCrypto.GeneratedApiKey first = ApiKeyCrypto.generateApiKey();
        ApiKeyCrypto.GeneratedApiKey second = ApiKeyCrypto.generateApiKey();
        assertNotEquals(first.rawKey(), second.rawKey());
        assertNotEquals(first.keyId(), second.keyId());
    }
}

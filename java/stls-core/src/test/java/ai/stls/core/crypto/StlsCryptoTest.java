package ai.stls.core.crypto;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Java mirror of node/stls-core/tests/crypto.smoke.ts and
 * python/stls-core/tests/test_stls_core_crypto.py (T01-T23). Pure
 * unit-level checks on StlsTransport/StlsEnvelope — no cross-language
 * fixture involved yet (see those packages' tests/interop for that
 * pattern, not ported here).
 *
 * T19/T23 (invalid direction value rejected) have no Java equivalent:
 * {@link StlsDirection} is a type-safe enum, so there is no reachable
 * "invalid direction string" to reject at runtime — see its Javadoc.
 */
class StlsCryptoTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String SESSION_ID = "test-session-id-0001";

    private static byte[] freshKey() {
        byte[] key = new byte[32];
        RANDOM.nextBytes(key);
        return key;
    }

    @Test
    void t01_envelopeHasAllFields() {
        StlsTransport transport = new StlsTransport(freshKey(), SESSION_ID);
        StlsEnvelope envelope = transport.encrypt("hello".getBytes(StandardCharsets.UTF_8));
        Map<String, String> d = envelope.toDict();
        assertTrue(d.containsKey("version"));
        assertTrue(d.containsKey("session_id"));
        assertTrue(d.containsKey("iv"));
        assertTrue(d.containsKey("ciphertext"));
        assertTrue(d.containsKey("tag"));
        assertTrue(d.containsKey("mac"));
        assertEquals("1.0", d.get("version"));
        assertEquals(transport.sessionId(), d.get("session_id"));
    }

    @Test
    void t02_roundTrip() {
        StlsTransport transport = new StlsTransport(freshKey(), SESSION_ID);

        byte[] plaintext = "test message 1234".getBytes(StandardCharsets.UTF_8);
        assertArrayEquals(plaintext, transport.decrypt(transport.encrypt(plaintext)));

        byte[] unicode = "Hello world 🌍".getBytes(StandardCharsets.UTF_8); // 🌍
        assertArrayEquals(unicode, transport.decrypt(transport.encrypt(unicode)));
    }

    @Test
    void t03_ivIsRandom() {
        StlsTransport transport = new StlsTransport(freshKey(), SESSION_ID);
        StlsEnvelope e1 = transport.encrypt("same payload".getBytes(StandardCharsets.UTF_8));
        StlsEnvelope e2 = transport.encrypt("same payload".getBytes(StandardCharsets.UTF_8));
        assertFalse(java.util.Arrays.equals(e1.iv(), e2.iv()));
        assertFalse(java.util.Arrays.equals(e1.ciphertext(), e2.ciphertext()));
    }

    @Test
    void t04_sessionIdMismatchThrows() {
        byte[] key = freshKey();
        StlsTransport t1 = new StlsTransport(key, "session-A");
        StlsTransport t2 = new StlsTransport(key, "session-B");
        StlsEnvelope envelope = t1.encrypt("payload".getBytes(StandardCharsets.UTF_8));
        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class, () -> t2.decrypt(envelope));
        assertTrue(ex.getMessage().contains("Session ID mismatch"));
    }

    @Test
    void t05_tamperedMacThrows() {
        StlsTransport transport = new StlsTransport(freshKey(), SESSION_ID);
        StlsEnvelope envelope = transport.encrypt("payload".getBytes(StandardCharsets.UTF_8));
        byte[] badMac = envelope.mac().clone();
        badMac[0] ^= 0xFF;
        StlsEnvelope tampered = new StlsEnvelope(envelope.sessionId(), envelope.iv(), envelope.ciphertext(), envelope.tag(), badMac);
        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class, () -> transport.decrypt(tampered));
        assertTrue(ex.getMessage().contains("MAC verification failed"));
    }

    @Test
    void t06_tamperedCiphertextThrows() {
        StlsTransport transport = new StlsTransport(freshKey(), SESSION_ID);
        StlsEnvelope envelope = transport.encrypt("original payload".getBytes(StandardCharsets.UTF_8));
        byte[] badCiphertext = envelope.ciphertext().clone();
        badCiphertext[0] ^= 0x01;
        StlsEnvelope tampered = new StlsEnvelope(envelope.sessionId(), envelope.iv(), badCiphertext, envelope.tag(), envelope.mac());
        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class, () -> transport.decrypt(tampered));
        assertTrue(ex.getMessage().contains("MAC verification failed"));
    }

    @Test
    void t07_t08_encryptJsonDecryptJsonRoundTrip() {
        StlsTransport transport = new StlsTransport(freshKey(), SESSION_ID);

        Map<String, Object> payload = new HashMap<>();
        payload.put("jsonrpc", "2.0");
        payload.put("method", "tools/call");
        payload.put("id", 1);
        Map<String, Object> params = new HashMap<>();
        params.put("name", "get_weather");
        params.put("city", "Roma");
        payload.put("params", params);

        Map<String, String> wire = transport.encryptJson(payload);
        Object decoded = transport.decryptJson(wire);
        assertEquals(payload.get("jsonrpc"), ((Map<?, ?>) decoded).get("jsonrpc"));
        assertEquals(payload.get("method"), ((Map<?, ?>) decoded).get("method"));

        List<Object> list = List.of(1, "due", Map.of("tre", 3), true);
        Map<String, String> wireList = transport.encryptJson(list);
        assertEquals(list.size(), ((List<?>) transport.decryptJson(wireList)).size());
    }

    @Test
    void t09_encKeyAndMacKeyDiffer_legacyModeSharesEncDecKeys() {
        byte[] key = freshKey();
        DerivedKeys derived = StlsTransport.deriveKeys(key);
        assertFalse(java.util.Arrays.equals(derived.encAesKey(), derived.encHmacKey()));
        assertArrayEquals(derived.encAesKey(), derived.decAesKey());
        assertArrayEquals(derived.encHmacKey(), derived.decHmacKey());
    }

    @Test
    void t10_sameKeyAndSessionId_identicalDerivedKeys() {
        byte[] key = freshKey();
        DerivedKeys d1 = StlsTransport.deriveKeys(key);
        DerivedKeys d2 = StlsTransport.deriveKeys(key);
        assertArrayEquals(d1.encAesKey(), d2.encAesKey());
        assertArrayEquals(d1.encHmacKey(), d2.encHmacKey());
    }

    @Test
    void t11_envelopeToDictFromDictRoundTrip() {
        StlsTransport transport = new StlsTransport(freshKey(), SESSION_ID);
        StlsEnvelope envelope = transport.encrypt("test".getBytes(StandardCharsets.UTF_8));
        StlsEnvelope restored = StlsEnvelope.fromDict(envelope.toDict());
        assertEquals(envelope.sessionId(), restored.sessionId());
        assertArrayEquals(envelope.iv(), restored.iv());
        assertArrayEquals(envelope.ciphertext(), restored.ciphertext());
        assertArrayEquals(envelope.tag(), restored.tag());
        assertArrayEquals(envelope.mac(), restored.mac());
        assertArrayEquals("test".getBytes(StandardCharsets.UTF_8), transport.decrypt(restored));
    }

    @Test
    void t12_emptyPlaintextRoundTrips() {
        StlsTransport transport = new StlsTransport(freshKey(), SESSION_ID);
        StlsEnvelope envelope = transport.encrypt(new byte[0]);
        assertArrayEquals(new byte[0], transport.decrypt(envelope));
    }

    @Test
    void t13_largePlaintextRoundTrips() {
        StlsTransport transport = new StlsTransport(freshKey(), SESSION_ID);
        byte[] plaintext = new byte[1024 * 1024];
        RANDOM.nextBytes(plaintext);
        StlsEnvelope envelope = transport.encrypt(plaintext);
        assertArrayEquals(plaintext, transport.decrypt(envelope));
    }

    @Test
    void t14_tamperedVersionFieldThrows() {
        StlsTransport transport = new StlsTransport(freshKey(), SESSION_ID);
        StlsEnvelope envelope = transport.encrypt("payload".getBytes(StandardCharsets.UTF_8));
        Map<String, String> wire = new HashMap<>(envelope.toDict());
        wire.put("version", "9.9"); // MAC/AAD were computed over version="1.0"
        assertThrows(RuntimeException.class, () -> transport.decrypt(StlsEnvelope.fromDict(wire)));
    }

    @Test
    void t15_tamperedSessionIdFieldThrows() {
        StlsTransport transport = new StlsTransport(freshKey(), SESSION_ID);
        StlsEnvelope envelope = transport.encrypt("payload".getBytes(StandardCharsets.UTF_8));
        Map<String, String> wire = new HashMap<>(envelope.toDict());
        wire.put("session_id", transport.sessionId() + "-tampered");
        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
                () -> transport.decrypt(StlsEnvelope.fromDict(wire)));
        assertTrue(ex.getMessage().contains("Session ID mismatch"));
    }

    @Test
    void t16_directionC2sS2cBidirectionalRoundTrip() {
        byte[] key = freshKey();
        StlsTransport client = new StlsTransport(key, SESSION_ID, StlsDirection.C2S);
        StlsTransport server = new StlsTransport(key, SESSION_ID, StlsDirection.S2C);

        byte[] request = "request from the client".getBytes(StandardCharsets.UTF_8);
        assertArrayEquals(request, server.decrypt(client.encrypt(request)));

        byte[] response = "response from the server".getBytes(StandardCharsets.UTF_8);
        assertArrayEquals(response, client.decrypt(server.encrypt(response)));
    }

    @Test
    void t17_directionKeysAreIndependent() {
        byte[] key = freshKey();
        StlsTransport client = new StlsTransport(key, SESSION_ID, StlsDirection.C2S);

        StlsEnvelope envelope = client.encrypt("for the server only".getBytes(StandardCharsets.UTF_8));
        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class, () -> client.decrypt(envelope));
        assertTrue(ex.getMessage().contains("MAC verification failed"));
    }

    @Test
    void t18_legacyModeVsDirectionModeKeysDiffer() {
        byte[] key = freshKey();
        StlsTransport legacy = new StlsTransport(key, SESSION_ID);
        StlsTransport labeled = new StlsTransport(key, SESSION_ID, StlsDirection.C2S);

        StlsEnvelope envelope = legacy.encrypt("legacy payload".getBytes(StandardCharsets.UTF_8));
        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class, () -> labeled.decrypt(envelope));
        assertTrue(ex.getMessage().contains("MAC verification failed"));
    }

    @Test
    void t20_fromDerivedKeysMatchesConstructor_noDirection() {
        byte[] key = freshKey();
        StlsTransport direct = new StlsTransport(key, SESSION_ID);
        DerivedKeys derived = StlsTransport.deriveKeys(key);
        StlsTransport reconstructed = StlsTransport.fromDerivedKeys(derived, SESSION_ID);

        StlsEnvelope envelope = direct.encrypt("hello".getBytes(StandardCharsets.UTF_8));
        assertArrayEquals("hello".getBytes(StandardCharsets.UTF_8), reconstructed.decrypt(envelope));

        StlsEnvelope envelope2 = reconstructed.encrypt("world".getBytes(StandardCharsets.UTF_8));
        assertArrayEquals("world".getBytes(StandardCharsets.UTF_8), direct.decrypt(envelope2));
    }

    @Test
    void t21_fromDerivedKeysMatchesConstructor_withDirection() {
        byte[] key = freshKey();
        StlsTransport directS2c = new StlsTransport(key, SESSION_ID, StlsDirection.S2C);
        DerivedKeys derivedC2s = StlsTransport.deriveKeys(key, StlsDirection.C2S);
        StlsTransport reconstructedC2s = StlsTransport.fromDerivedKeys(derivedC2s, SESSION_ID, StlsDirection.C2S);

        StlsEnvelope envelope = reconstructedC2s.encrypt("c2s payload".getBytes(StandardCharsets.UTF_8));
        assertArrayEquals("c2s payload".getBytes(StandardCharsets.UTF_8), directS2c.decrypt(envelope));
    }

    @Test
    void t22_deriveKeysWithoutDirection_sharedPair() {
        DerivedKeys derived = StlsTransport.deriveKeys(freshKey());
        assertArrayEquals(derived.encAesKey(), derived.decAesKey());
        assertArrayEquals(derived.encHmacKey(), derived.decHmacKey());
    }

    @Test
    void handshakeProof_deterministicAndFieldBound() {
        byte[] sessionKey = freshKey();
        byte[] nonce = new byte[16];
        RANDOM.nextBytes(nonce);

        byte[] proof1 = HandshakeProof.compute(sessionKey, SESSION_ID, "kid-1", "stls", "AES-256-GCM", "HMAC-SHA256", "HKDF-Expand", nonce);
        byte[] proof2 = HandshakeProof.compute(sessionKey, SESSION_ID, "kid-1", "stls", "AES-256-GCM", "HMAC-SHA256", "HKDF-Expand", nonce);
        assertArrayEquals(proof1, proof2);

        byte[] proofDifferentKid = HandshakeProof.compute(sessionKey, SESSION_ID, "kid-2", "stls", "AES-256-GCM", "HMAC-SHA256", "HKDF-Expand", nonce);
        assertNotEquals(bytesToHex(proof1), bytesToHex(proofDifferentKid));
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}

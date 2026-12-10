package ai.stls.core.handshake;

import ai.stls.core.providers.KeySessionProvider;
import ai.stls.core.providers.KeySessionProviderType;
import ai.stls.core.providers.base.KeyProviderClientBase;
import ai.stls.core.providers.base.KeyProviderServerBase;
import ai.stls.core.session.InMemorySessionCache;
import ai.stls.core.session.SessionCache;
import org.junit.jupiter.api.Test;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Java mirror of node/stls-core/tests/handshake.smoke.ts (H01-H18) and
 * python/stls-core/tests/test_stls_core_handshake.py — issue #36's
 * widened handshake proof (binds session_id, kid, protocol and the
 * declared algorithm fields, not just the nonce). The P01-P04 PQC cases
 * are out of scope: no PQC provider/handshake is ported here yet.
 */
class HandshakeTest {

    private static final SecureRandom RANDOM = new SecureRandom();

    private record ValidHandshake(HandshakeRequest request, HandshakeResponse response, byte[] sessionKey) {
    }

    private static ValidHandshake validHandshake() {
        KeySessionProvider serverProvider = new KeyProviderServerBase().createProviderSession();
        KeySessionProvider clientProvider = new KeyProviderClientBase().createProviderSession();

        HandshakeRequest request = HandshakeRequest.generate("test-client");
        HandshakeResponse response = Handshake.performHandshake(
                request, serverProvider, new InMemorySessionCache(), null).join();

        String kid = clientProvider.getSessionKeyIdentifier(null).join();
        byte[] sessionKey = clientProvider.getSessionKeyData(kid).join();
        return new ValidHandshake(request, response, sessionKey);
    }

    private static HandshakeError expectHandshakeError(CompletableFuture<?> future) {
        try {
            future.join();
        } catch (CompletionException e) {
            if (e.getCause() instanceof HandshakeError he) {
                return he;
            }
            throw e;
        } catch (HandshakeError e) {
            return e;
        }
        throw new AssertionError("expected a HandshakeError");
    }

    @Test
    void h01_handshakeBaseFieldsPresent() {
        KeySessionProvider serverProvider = new KeyProviderServerBase().createProviderSession();
        HandshakeRequest request = HandshakeRequest.generate("test-client");
        HandshakeResponse response = Handshake.performHandshake(
                request, serverProvider, new InMemorySessionCache(), null).join();

        assertTrue(response.sessionId() != null && !response.sessionId().isEmpty());
        assertTrue(response.kid() != null && !response.kid().isEmpty());
        assertTrue(response.proof() != null && !response.proof().isEmpty());
        assertEquals("AES-256-GCM", response.encryption());
        assertEquals("HMAC-SHA256", response.hmac());
        assertEquals("HKDF-Expand-SHA256", response.keyDerivation());
    }

    @Test
    void h02_proofValidWithRealClientKey() {
        ValidHandshake v = validHandshake();
        assertTrue(Handshake.verifyHandshakeProof(v.sessionKey(), v.request().nonce(), v.response()));
    }

    @Test
    void h03_proofInvalidWithWrongKey() {
        ValidHandshake v = validHandshake();
        byte[] wrongKey = new byte[32];
        RANDOM.nextBytes(wrongKey);
        assertFalse(Handshake.verifyHandshakeProof(wrongKey, v.request().nonce(), v.response()));
    }

    @Test
    void h04_sessionIdIsValidUuid() {
        ValidHandshake v = validHandshake();
        UUID.fromString(v.response().sessionId()); // throws IllegalArgumentException if not a UUID
    }

    @Test
    void h05_sessionRegisteredInCache() {
        KeySessionProvider serverProvider = new KeyProviderServerBase().createProviderSession();
        SessionCache cache = new InMemorySessionCache();
        HandshakeRequest request = HandshakeRequest.generate("test-client");
        HandshakeResponse response = Handshake.performHandshake(request, serverProvider, cache, null).join();

        Optional<ai.stls.core.crypto.StlsTransport> transport = cache.get(response.sessionId()).join();
        assertTrue(transport.isPresent());
        assertEquals(response.sessionId(), transport.get().sessionId());
    }

    @Test
    void h06_generatedNonceIs32Bytes() {
        HandshakeRequest request = HandshakeRequest.generate("client-1");
        assertEquals(32, Base64.getDecoder().decode(request.nonce()).length);
    }

    @Test
    void h07_nonceTooShort() {
        KeySessionProvider serverProvider = new KeyProviderServerBase().createProviderSession();
        HandshakeRequest request = new HandshakeRequest("c", Base64.getEncoder().encodeToString("short".getBytes()), "1.0", null);
        HandshakeError error = expectHandshakeError(
                Handshake.performHandshake(request, serverProvider, new InMemorySessionCache(), null));
        assertEquals(-32600, error.code());
    }

    @Test
    void h08_nonceNotValidBase64() {
        KeySessionProvider serverProvider = new KeyProviderServerBase().createProviderSession();
        HandshakeRequest request = new HandshakeRequest("c", "!!!not-base64!!!", "1.0", null);
        HandshakeError error = expectHandshakeError(
                Handshake.performHandshake(request, serverProvider, new InMemorySessionCache(), null));
        assertEquals(-32600, error.code());
    }

    @Test
    void h09_emptySessionKeyRaisesHandshakeError() {
        KeySessionProvider nullProvider = new KeySessionProvider() {
            @Override
            public KeySessionProviderType getSessionType() {
                return KeySessionProviderType.SERVER;
            }

            @Override
            public CompletableFuture<String> getSessionKeyIdentifier(String hintKid) {
                return CompletableFuture.completedFuture("kid-null");
            }

            @Override
            public void setSessionKeyIdentifier(String sessionKeyIdentifier) {
            }

            @Override
            public CompletableFuture<byte[]> getSessionKeyData(String sessionKeyIdentifier) {
                return CompletableFuture.completedFuture(new byte[0]);
            }

            @Override
            public String getPeerIdentity() {
                return null;
            }
        };

        HandshakeRequest request = HandshakeRequest.generate("test-client");
        expectHandshakeError(Handshake.performHandshake(request, nullProvider, new InMemorySessionCache(), null));
    }

    @Test
    void h10_twoHandshakesDifferentSessionIds() {
        KeySessionProvider serverProvider = new KeyProviderServerBase().createProviderSession();
        SessionCache cache = new InMemorySessionCache();
        HandshakeResponse resp1 = Handshake.performHandshake(HandshakeRequest.generate("A"), serverProvider, cache, null).join();
        HandshakeResponse resp2 = Handshake.performHandshake(HandshakeRequest.generate("B"), serverProvider, cache, null).join();
        assertNotEquals(resp1.sessionId(), resp2.sessionId());
    }

    @Test
    void h11_transportFromCacheRoundTrips() {
        KeySessionProvider serverProvider = new KeyProviderServerBase().createProviderSession();
        SessionCache cache = new InMemorySessionCache();
        HandshakeResponse response = Handshake.performHandshake(HandshakeRequest.generate("c"), serverProvider, cache, null).join();
        ai.stls.core.crypto.StlsTransport transport = cache.get(response.sessionId()).join().orElseThrow();
        byte[] plaintext = "payload di test post-handshake".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        assertArrayEquals(plaintext, transport.decrypt(transport.encrypt(plaintext)));
    }

    @Test
    void h12_h17_tamperingEachBoundFieldInvalidatesProof() {
        record TamperCase(String field, String value) {
        }
        TamperCase[] cases = {
                new TamperCase("session_id", UUID.randomUUID().toString()),
                new TamperCase("kid", "attacker-chosen-kid"),
                new TamperCase("protocol", "9.9"),
                new TamperCase("encryption", "AES-128-CBC"),
                new TamperCase("hmac", "HMAC-SHA1"),
                new TamperCase("key_derivation", "none"),
        };

        for (TamperCase tc : cases) {
            ValidHandshake v = validHandshake();
            assertTrue(Handshake.verifyHandshakeProof(v.sessionKey(), v.request().nonce(), v.response()));

            HandshakeResponse r = v.response();
            HandshakeResponse tampered = switch (tc.field()) {
                case "session_id" -> new HandshakeResponse(tc.value(), r.kid(), r.proof(), r.protocol(), r.encryption(), r.hmac(), r.keyDerivation());
                case "kid" -> new HandshakeResponse(r.sessionId(), tc.value(), r.proof(), r.protocol(), r.encryption(), r.hmac(), r.keyDerivation());
                case "protocol" -> new HandshakeResponse(r.sessionId(), r.kid(), r.proof(), tc.value(), r.encryption(), r.hmac(), r.keyDerivation());
                case "encryption" -> new HandshakeResponse(r.sessionId(), r.kid(), r.proof(), r.protocol(), tc.value(), r.hmac(), r.keyDerivation());
                case "hmac" -> new HandshakeResponse(r.sessionId(), r.kid(), r.proof(), r.protocol(), r.encryption(), tc.value(), r.keyDerivation());
                case "key_derivation" -> new HandshakeResponse(r.sessionId(), r.kid(), r.proof(), r.protocol(), r.encryption(), r.hmac(), tc.value());
                default -> throw new IllegalStateException(tc.field());
            };

            assertFalse(Handshake.verifyHandshakeProof(v.sessionKey(), v.request().nonce(), tampered),
                    "tampering " + tc.field() + " should invalidate the proof");
        }
    }

    @Test
    void h18_proofIsNotNaiveHmacOverRawSessionKey() throws NoSuchAlgorithmException {
        ValidHandshake v = validHandshake();
        byte[] nonceBytes = Base64.getDecoder().decode(v.request().nonce());

        byte[] naiveProof;
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(v.sessionKey(), "HmacSHA256"));
            naiveProof = mac.doFinal(nonceBytes);
        } catch (java.security.InvalidKeyException e) {
            throw new RuntimeException(e);
        }

        byte[] receivedProof = Base64.getDecoder().decode(v.response().proof());
        assertFalse(java.util.Arrays.equals(naiveProof, receivedProof));
    }
}

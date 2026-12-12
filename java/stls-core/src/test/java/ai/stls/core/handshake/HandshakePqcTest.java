package ai.stls.core.handshake;

import ai.stls.core.crypto.StlsTransport;
import ai.stls.core.providers.KeySessionProvider;
import ai.stls.core.providers.pqc.KeyProviderClientPqc;
import ai.stls.core.providers.pqc.KeySessionProviderPqc;
import ai.stls.core.providers.pqc.PqcCrypto;
import ai.stls.core.session.InMemorySessionCache;
import ai.stls.core.session.SessionCache;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.UUID;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Java mirror of the P01-P04 PQC proof-tampering cases in
 * node/stls-core/tests/handshake.smoke.ts — no liboqs/native KEM
 * dependency needed for those: computeHandshakeProof()/
 * verifyPqcHandshakeProof() never touch the KEM machinery, so a
 * manually-built PqcHandshakeResponse is enough, same as there.
 *
 * Also adds two full real round trips (new coverage — neither Python
 * nor Node has a same-process unit test exercising the real KEM end to
 * end, only cross-language interop scripts; see PqcCryptoTest's class
 * Javadoc): one through the {@code KeyProviderClientPqc}/
 * {@code KeySessionProviderPqc} abstraction, one through the
 * free-standing {@code HandshakePqc.deriveSessionKeyClient()} for a
 * caller that generated its own KEM keys without going through a
 * provider at all — exercising both client-side paths this package
 * exposes.
 */
class HandshakePqcTest {

    private static final SecureRandom RANDOM = new SecureRandom();

    private record ValidPqcResponseAndKey(byte[] sessionKey, String nonce, PqcHandshakeResponse response) {
    }

    private static ValidPqcResponseAndKey validPqcResponseAndKey() {
        byte[] sessionKey = randomBytes(32);
        String nonce = Base64.getEncoder().encodeToString(randomBytes(32));
        PqcHandshakeResponse resp = new PqcHandshakeResponse(
                UUID.randomUUID().toString(),
                UUID.randomUUID().toString(),
                "",
                Base64.getEncoder().encodeToString(randomBytes(32)),
                Base64.getEncoder().encodeToString(randomBytes(100)),
                "1.0", "AES-256-GCM", "HMAC-SHA256", "HKDF-SHA256+X25519+ML-KEM-768");

        byte[] proofBytes = ai.stls.core.crypto.HandshakeProof.compute(
                sessionKey, resp.sessionId(), resp.kid(), resp.protocol(),
                resp.encryption(), resp.hmac(), resp.keyDerivation(),
                Base64.getDecoder().decode(nonce));
        PqcHandshakeResponse withProof = new PqcHandshakeResponse(
                resp.sessionId(), resp.kid(), Base64.getEncoder().encodeToString(proofBytes),
                resp.serverX25519PublicKey(), resp.mlkemCiphertext(),
                resp.protocol(), resp.encryption(), resp.hmac(), resp.keyDerivation());

        return new ValidPqcResponseAndKey(sessionKey, nonce, withProof);
    }

    @Test
    void p01_pqcProofValidBeforeTampering() {
        ValidPqcResponseAndKey v = validPqcResponseAndKey();
        assertTrue(HandshakePqc.verifyPqcHandshakeProof(v.sessionKey(), v.nonce(), v.response()));
    }

    @Test
    void p02_tamperingEachBoundFieldInvalidatesPqcProof() {
        record TamperCase(String field, Function<PqcHandshakeResponse, PqcHandshakeResponse> apply) {
        }
        TamperCase[] cases = {
                new TamperCase("session_id", r -> new PqcHandshakeResponse("attacker-chosen-session-id", r.kid(), r.proof(), r.serverX25519PublicKey(), r.mlkemCiphertext(), r.protocol(), r.encryption(), r.hmac(), r.keyDerivation())),
                new TamperCase("kid", r -> new PqcHandshakeResponse(r.sessionId(), "attacker-chosen-kid", r.proof(), r.serverX25519PublicKey(), r.mlkemCiphertext(), r.protocol(), r.encryption(), r.hmac(), r.keyDerivation())),
                new TamperCase("protocol", r -> new PqcHandshakeResponse(r.sessionId(), r.kid(), r.proof(), r.serverX25519PublicKey(), r.mlkemCiphertext(), "9.9", r.encryption(), r.hmac(), r.keyDerivation())),
                new TamperCase("encryption", r -> new PqcHandshakeResponse(r.sessionId(), r.kid(), r.proof(), r.serverX25519PublicKey(), r.mlkemCiphertext(), r.protocol(), "AES-128-CBC", r.hmac(), r.keyDerivation())),
                new TamperCase("hmac", r -> new PqcHandshakeResponse(r.sessionId(), r.kid(), r.proof(), r.serverX25519PublicKey(), r.mlkemCiphertext(), r.protocol(), r.encryption(), "HMAC-SHA1", r.keyDerivation())),
                new TamperCase("key_derivation", r -> new PqcHandshakeResponse(r.sessionId(), r.kid(), r.proof(), r.serverX25519PublicKey(), r.mlkemCiphertext(), r.protocol(), r.encryption(), r.hmac(), "none")),
        };

        for (TamperCase tc : cases) {
            ValidPqcResponseAndKey v = validPqcResponseAndKey();
            PqcHandshakeResponse tampered = tc.apply().apply(v.response());
            assertFalse(HandshakePqc.verifyPqcHandshakeProof(v.sessionKey(), v.nonce(), tampered),
                    "tampering PQC " + tc.field() + " should invalidate the proof");
        }
    }

    @Test
    void p03_pqcProofDoesNotUseRawSessionKeyDirectly() throws Exception {
        ValidPqcResponseAndKey v = validPqcResponseAndKey();
        byte[] nonceBytes = Base64.getDecoder().decode(v.nonce());

        javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
        mac.init(new javax.crypto.spec.SecretKeySpec(v.sessionKey(), "HmacSHA256"));
        byte[] naiveProof = mac.doFinal(nonceBytes);

        byte[] receivedProof = Base64.getDecoder().decode(v.response().proof());
        assertFalse(java.util.Arrays.equals(naiveProof, receivedProof));
    }

    @Test
    void p04_kemFieldsAreNotPartOfPqcProofInput() {
        ValidPqcResponseAndKey v = validPqcResponseAndKey();
        PqcHandshakeResponse withDifferentKemFields = new PqcHandshakeResponse(
                v.response().sessionId(), v.response().kid(), v.response().proof(),
                Base64.getEncoder().encodeToString(randomBytes(32)),
                Base64.getEncoder().encodeToString(randomBytes(100)),
                v.response().protocol(), v.response().encryption(), v.response().hmac(), v.response().keyDerivation());

        assertTrue(HandshakePqc.verifyPqcHandshakeProof(v.sessionKey(), v.nonce(), withDifferentKemFields));
    }

    /**
     * Round trip through the {@code KeyProviderClientPqc}/
     * {@code KeySessionProviderPqc} abstraction — the path a caller
     * using the provider API (same shape as {@code base}/the Arqit
     * provider) would take. The client's KEM private material never
     * leaves the provider; derivation happens via the session's own
     * {@code deriveSessionKey()}.
     */
    @Test
    void providerRoundTrip_serverAndClientAgreeAndTransportWorks() {
        KeyProviderClientPqc clientProvider = new KeyProviderClientPqc();
        clientProvider.start().join();
        KeySessionProvider clientSession = clientProvider.createProviderSession();

        PqcHandshakeRequest request = PqcHandshakeRequest.generate(
                "test-client", clientProvider.x25519PublicKey(), clientProvider.mlkemPublicKey());

        SessionCache cache = new InMemorySessionCache();
        PqcHandshakeResponse response = HandshakePqc.performPqcHandshake(request, cache, null).join();

        byte[] clientSessionKey = ((KeySessionProviderPqc) clientSession).deriveSessionKey(
                Base64.getDecoder().decode(response.serverX25519PublicKey()),
                Base64.getDecoder().decode(response.mlkemCiphertext()),
                Base64.getDecoder().decode(request.nonce()));

        assertTrue(HandshakePqc.verifyPqcHandshakeProof(clientSessionKey, request.nonce(), response));

        StlsTransport serverTransport = cache.get(response.sessionId()).join().orElseThrow();
        StlsTransport clientTransport = new StlsTransport(clientSessionKey, response.sessionId());

        byte[] plaintext = "hybrid PQC round trip via the provider".getBytes(StandardCharsets.UTF_8);
        assertArrayEquals(plaintext, serverTransport.decrypt(clientTransport.encrypt(plaintext)));
        assertArrayEquals(plaintext, clientTransport.decrypt(serverTransport.encrypt(plaintext)));
    }

    /**
     * Round trip through the free-standing
     * {@code HandshakePqc.deriveSessionKeyClient()} — the path for a
     * caller that generated its own KEM keys directly via
     * {@code PqcCrypto}, without going through a {@code KeyProvider} at
     * all.
     */
    @Test
    void freeFunctionRoundTrip_serverAndClientAgreeAndTransportWorks() {
        PqcCrypto.X25519KeyPair clientX25519 = PqcCrypto.x25519GenerateKeypair();
        PqcCrypto.MlkemKeyPair clientMlkem = PqcCrypto.mlkemGenerateKeypair();

        PqcHandshakeRequest request = PqcHandshakeRequest.generate(
                "test-client", clientX25519.publicKey(), clientMlkem.publicKey());

        SessionCache cache = new InMemorySessionCache();
        PqcHandshakeResponse response = HandshakePqc.performPqcHandshake(request, cache, null).join();

        byte[] clientSessionKey = HandshakePqc.deriveSessionKeyClient(
                clientX25519.privateKey(), clientMlkem.privateKey(), response, request.nonce());

        assertTrue(HandshakePqc.verifyPqcHandshakeProof(clientSessionKey, request.nonce(), response));
        assertNotEquals("", response.proof());

        StlsTransport serverTransport = cache.get(response.sessionId()).join().orElseThrow();
        StlsTransport clientTransport = new StlsTransport(clientSessionKey, response.sessionId());

        byte[] plaintext = "hybrid PQC round trip via the free function".getBytes(StandardCharsets.UTF_8);
        assertArrayEquals(plaintext, serverTransport.decrypt(clientTransport.encrypt(plaintext)));
        assertArrayEquals(plaintext, clientTransport.decrypt(serverTransport.encrypt(plaintext)));
    }

    @Test
    void nonceTooShortRaisesPqcHandshakeError() {
        PqcCrypto.X25519KeyPair clientX25519 = PqcCrypto.x25519GenerateKeypair();
        PqcCrypto.MlkemKeyPair clientMlkem = PqcCrypto.mlkemGenerateKeypair();
        PqcHandshakeRequest request = new PqcHandshakeRequest(
                "c", Base64.getEncoder().encodeToString("short".getBytes(StandardCharsets.UTF_8)),
                Base64.getEncoder().encodeToString(clientX25519.publicKey()),
                Base64.getEncoder().encodeToString(clientMlkem.publicKey()), "1.0", null);

        PqcHandshakeError error = expectPqcHandshakeError(
                HandshakePqc.performPqcHandshake(request, new InMemorySessionCache(), null));
        assertEquals(-32600, error.code());
    }

    @Test
    void wrongSizeX25519PublicKeyRaisesPqcHandshakeError() {
        PqcHandshakeRequest request = new PqcHandshakeRequest(
                "c", Base64.getEncoder().encodeToString(randomBytes(32)),
                Base64.getEncoder().encodeToString(randomBytes(31)), // wrong size
                Base64.getEncoder().encodeToString(randomBytes(1184)), "1.0", null);

        PqcHandshakeError error = expectPqcHandshakeError(
                HandshakePqc.performPqcHandshake(request, new InMemorySessionCache(), null));
        assertEquals(-32600, error.code());
    }

    private static PqcHandshakeError expectPqcHandshakeError(java.util.concurrent.CompletableFuture<?> future) {
        try {
            future.join();
        } catch (java.util.concurrent.CompletionException e) {
            if (e.getCause() instanceof PqcHandshakeError pe) {
                return pe;
            }
            throw e;
        } catch (PqcHandshakeError e) {
            return e;
        }
        throw new AssertionError("expected a PqcHandshakeError");
    }

    private static byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        RANDOM.nextBytes(bytes);
        return bytes;
    }
}

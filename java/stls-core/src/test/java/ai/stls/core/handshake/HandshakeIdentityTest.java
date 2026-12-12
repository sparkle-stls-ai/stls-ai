package ai.stls.core.handshake;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Java mirror of node/stls-core's tests/handshake-identity.smoke.ts
 * (checks I01-I15) and python/stls-core's
 * test_stls_core_handshake_identity.py.
 *
 * {@code fromEnv()}/{@code handshakeIdentityRequired()}'s actual
 * env-var reading is exercised indirectly via {@link HandshakePqcTest}/
 * {@link ClientHandshakeTest} (which construct signers/verifiers
 * directly, not through the environment) — this class only confirms
 * the "nothing set" default (safe to assert in-process: no production
 * code here mutates {@code System.getenv()}, so the ambient test
 * environment genuinely has none of these set, unlike a reflection
 * hack to fake it, which JDK 17+'s module encapsulation blocks anyway
 * without {@code --add-opens java.base/java.util=ALL-UNNAMED}).
 */
class HandshakeIdentityTest {

    // ── Ed25519 primitives ──────────────────────────────────────────────

    @Test
    void ed25519SignVerifyRoundTrips() {
        HandshakeIdentity.Ed25519KeyPair keyPair = HandshakeIdentity.ed25519GenerateKeypair();
        byte[] message = "transcript bytes".getBytes(StandardCharsets.UTF_8);
        byte[] signature = HandshakeIdentity.ed25519Sign(keyPair.privateKey(), message);
        assertTrue(HandshakeIdentity.ed25519Verify(keyPair.publicKey(), message, signature));
    }

    @Test
    void ed25519VerifyRejectsTamperedMessage() {
        HandshakeIdentity.Ed25519KeyPair keyPair = HandshakeIdentity.ed25519GenerateKeypair();
        byte[] signature = HandshakeIdentity.ed25519Sign(keyPair.privateKey(), "original".getBytes(StandardCharsets.UTF_8));
        assertFalse(HandshakeIdentity.ed25519Verify(keyPair.publicKey(), "tampered".getBytes(StandardCharsets.UTF_8), signature));
    }

    @Test
    void ed25519VerifyRejectsWrongKey() {
        HandshakeIdentity.Ed25519KeyPair keyPair = HandshakeIdentity.ed25519GenerateKeypair();
        HandshakeIdentity.Ed25519KeyPair other = HandshakeIdentity.ed25519GenerateKeypair();
        byte[] message = "transcript bytes".getBytes(StandardCharsets.UTF_8);
        byte[] signature = HandshakeIdentity.ed25519Sign(keyPair.privateKey(), message);
        assertFalse(HandshakeIdentity.ed25519Verify(other.publicKey(), message, signature));
    }

    @Test
    void ed25519VerifyNeverThrowsOnMalformedInput() {
        assertFalse(HandshakeIdentity.ed25519Verify(new byte[]{1, 2, 3}, "m".getBytes(StandardCharsets.UTF_8), new byte[]{4, 5}));
    }

    // ── ML-DSA-65 primitives ─────────────────────────────────────────────

    @Test
    void mldsaSignVerifyRoundTrips() {
        HandshakeIdentity.MldsaKeyPair keyPair = HandshakeIdentity.mldsaGenerateKeypair();
        byte[] message = "transcript bytes".getBytes(StandardCharsets.UTF_8);
        byte[] signature = HandshakeIdentity.mldsaSign(keyPair.secretKey(), message);
        assertTrue(HandshakeIdentity.mldsaVerify(keyPair.publicKey(), message, signature));
    }

    @Test
    void mldsaVerifyRejectsTamperedMessage() {
        HandshakeIdentity.MldsaKeyPair keyPair = HandshakeIdentity.mldsaGenerateKeypair();
        byte[] signature = HandshakeIdentity.mldsaSign(keyPair.secretKey(), "original".getBytes(StandardCharsets.UTF_8));
        assertFalse(HandshakeIdentity.mldsaVerify(keyPair.publicKey(), "tampered".getBytes(StandardCharsets.UTF_8), signature));
    }

    @Test
    void mldsaVerifyRejectsWrongKey() {
        HandshakeIdentity.MldsaKeyPair keyPair = HandshakeIdentity.mldsaGenerateKeypair();
        HandshakeIdentity.MldsaKeyPair other = HandshakeIdentity.mldsaGenerateKeypair();
        byte[] message = "transcript bytes".getBytes(StandardCharsets.UTF_8);
        byte[] signature = HandshakeIdentity.mldsaSign(keyPair.secretKey(), message);
        assertFalse(HandshakeIdentity.mldsaVerify(other.publicKey(), message, signature));
    }

    @Test
    void mldsaVerifyNeverThrowsOnMalformedInput() {
        assertFalse(HandshakeIdentity.mldsaVerify(new byte[]{1, 2, 3}, "m".getBytes(StandardCharsets.UTF_8), new byte[]{4, 5}));
    }

    // ── Transcript determinism ──────────────────────────────────────────

    @Test
    void transcriptIsDeterministic() {
        byte[] t1 = HandshakeIdentity.buildHandshakeIdentityTranscript(
                "sid", "kid", "2.0", "AES-256-GCM", "HMAC-SHA256", "HKDF-SHA256+X25519+ML-KEM-768",
                new byte[]{1, 2, 3}, new byte[]{4, 5, 6}, new byte[]{7, 8, 9});
        byte[] t2 = HandshakeIdentity.buildHandshakeIdentityTranscript(
                "sid", "kid", "2.0", "AES-256-GCM", "HMAC-SHA256", "HKDF-SHA256+X25519+ML-KEM-768",
                new byte[]{1, 2, 3}, new byte[]{4, 5, 6}, new byte[]{7, 8, 9});
        assertArrayEquals(t1, t2);
    }

    @Test
    void transcriptChangesWithKemOutput() {
        byte[] t1 = HandshakeIdentity.buildHandshakeIdentityTranscript(
                "sid", "kid", "2.0", "AES-256-GCM", "HMAC-SHA256", "HKDF-SHA256+X25519+ML-KEM-768",
                new byte[]{1, 2, 3}, new byte[]{4, 5, 6}, new byte[]{7, 8, 9});
        byte[] t2 = HandshakeIdentity.buildHandshakeIdentityTranscript(
                "sid", "kid", "2.0", "AES-256-GCM", "HMAC-SHA256", "HKDF-SHA256+X25519+ML-KEM-768",
                new byte[]{1, 2, 3}, new byte[]{9, 9, 9}, new byte[]{7, 8, 9}); // different server X25519 pub
        assertFalse(java.util.Arrays.equals(t1, t2));
    }

    // ── StaticPinnedKeySigner / StaticPinnedKeyVerifier ─────────────────

    @Test
    void signerRequiresAtLeastOneKey() {
        assertThrows(IllegalArgumentException.class, () -> new StaticPinnedKeySigner(null, null));
    }

    @Test
    void verifierRequiresAtLeastOneKey() {
        assertThrows(IllegalArgumentException.class, () -> new StaticPinnedKeyVerifier(null, null));
    }

    @Test
    void hybridSignerSignsBothAlgorithmsAndVerifierRequiresBoth() {
        HandshakeIdentity.Ed25519KeyPair ed = HandshakeIdentity.ed25519GenerateKeypair();
        HandshakeIdentity.MldsaKeyPair ml = HandshakeIdentity.mldsaGenerateKeypair();
        StaticPinnedKeySigner signer = new StaticPinnedKeySigner(ed.privateKey(), ml.secretKey());
        StaticPinnedKeyVerifier verifier = new StaticPinnedKeyVerifier(ed.publicKey(), ml.publicKey());

        byte[] transcript = "handshake transcript".getBytes(StandardCharsets.UTF_8);
        Map<String, String> signatures = signer.sign(transcript);
        assertEquals(2, signatures.size());
        assertTrue(verifier.verify(transcript, signatures));

        // Dropping either signature must fail the hybrid verifier — "at
        // least one passes" would let a break of just ONE algorithm forge
        // a valid-looking handshake.
        assertFalse(verifier.verify(transcript, Map.of("ed25519", signatures.get("ed25519"))));
        assertFalse(verifier.verify(transcript, Map.of("mldsa65", signatures.get("mldsa65"))));
    }

    @Test
    void verifierFailsOnMissingSignature() {
        HandshakeIdentity.Ed25519KeyPair ed = HandshakeIdentity.ed25519GenerateKeypair();
        StaticPinnedKeyVerifier verifier = new StaticPinnedKeyVerifier(ed.publicKey(), null);
        assertFalse(verifier.verify("t".getBytes(StandardCharsets.UTF_8), Map.of()));
    }

    @Test
    void verifierFailsOnMalformedBase64Signature() {
        HandshakeIdentity.Ed25519KeyPair ed = HandshakeIdentity.ed25519GenerateKeypair();
        StaticPinnedKeyVerifier verifier = new StaticPinnedKeyVerifier(ed.publicKey(), null);
        assertFalse(verifier.verify("t".getBytes(StandardCharsets.UTF_8), Map.of("ed25519", "not valid base64!!")));
    }

    // ── fromEnv() / handshakeIdentityRequired() — ambient "unset" default ──

    @Test
    void signerFromEnvEmptyWhenNoKeysSet() {
        assertEquals(Optional.empty(), StaticPinnedKeySigner.fromEnv());
    }

    @Test
    void verifierFromEnvEmptyWhenNoKeysSet() {
        assertEquals(Optional.empty(), StaticPinnedKeyVerifier.fromEnv());
    }

    @Test
    void handshakeIdentityRequiredDefaultsToFalse() {
        assertFalse(HandshakeIdentity.handshakeIdentityRequired());
    }
}

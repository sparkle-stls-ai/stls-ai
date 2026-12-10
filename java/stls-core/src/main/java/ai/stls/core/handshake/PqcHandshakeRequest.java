package ai.stls.core.handshake;

import com.fasterxml.jackson.annotation.JsonProperty;

import java.security.SecureRandom;
import java.util.Base64;

import static ai.stls.core.StlsCoreConstants.STLS_VERSION;

/**
 * Port of PQCHandshakeRequest in python/stls-core
 * (stls_core_handshake_pqc.py) and node/stls-core (handshake-pqc.ts).
 */
public record PqcHandshakeRequest(
        @JsonProperty("client_id") String clientId,
        /** 32 random bytes, base64 — HMAC proof + HKDF salt. Single-use. */
        @JsonProperty("nonce") String nonce,
        /** Client's X25519 public key, 32 bytes base64. */
        @JsonProperty("x25519_public_key") String x25519PublicKey,
        /** Client's ML-KEM-768 public key, base64. */
        @JsonProperty("mlkem_public_key") String mlkemPublicKey,
        @JsonProperty("protocol") String protocol) {

    private static final SecureRandom RANDOM = new SecureRandom();

    public static PqcHandshakeRequest generate(String clientId, byte[] x25519PublicKeyBytes, byte[] mlkemPublicKeyBytes) {
        byte[] nonce = new byte[32];
        RANDOM.nextBytes(nonce);
        return new PqcHandshakeRequest(
                clientId,
                Base64.getEncoder().encodeToString(nonce),
                Base64.getEncoder().encodeToString(x25519PublicKeyBytes),
                Base64.getEncoder().encodeToString(mlkemPublicKeyBytes),
                STLS_VERSION);
    }
}

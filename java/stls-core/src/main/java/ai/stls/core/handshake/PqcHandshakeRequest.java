package ai.stls.core.handshake;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;

import static ai.stls.core.StlsCoreConstants.STLS_VERSION;
import static ai.stls.core.StlsCoreConstants.SUPPORTED_PROTOCOL_VERSIONS;

/**
 * Port of PQCHandshakeRequest in python/stls-core
 * (stls_core_handshake_pqc.py) and node/stls-core (handshake-pqc.ts).
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record PqcHandshakeRequest(
        @JsonProperty("client_id") String clientId,
        /** 32 random bytes, base64 — HMAC proof + HKDF salt. Single-use. */
        @JsonProperty("nonce") String nonce,
        /** Client's X25519 public key, 32 bytes base64. */
        @JsonProperty("x25519_public_key") String x25519PublicKey,
        /** Client's ML-KEM-768 public key, base64. */
        @JsonProperty("mlkem_public_key") String mlkemPublicKey,
        /** Legacy single-version field, kept for older clients. Ignored by a server new enough to read supportedProtocols. */
        @JsonProperty("protocol") String protocol,
        /**
         * All protocol versions this client can speak (issue #106); the
         * server negotiates the highest one both sides support. null
         * means an old client that predates #106 — treated as
         * supporting ONLY {@code protocol} above, never defaulted to
         * this build's full capability list.
         */
        @JsonProperty("supported_protocols") List<String> supportedProtocols) {

    private static final SecureRandom RANDOM = new SecureRandom();

    public static PqcHandshakeRequest generate(String clientId, byte[] x25519PublicKeyBytes, byte[] mlkemPublicKeyBytes) {
        byte[] nonce = new byte[32];
        RANDOM.nextBytes(nonce);
        return new PqcHandshakeRequest(
                clientId,
                Base64.getEncoder().encodeToString(nonce),
                Base64.getEncoder().encodeToString(x25519PublicKeyBytes),
                Base64.getEncoder().encodeToString(mlkemPublicKeyBytes),
                STLS_VERSION,
                SUPPORTED_PROTOCOL_VERSIONS);
    }
}

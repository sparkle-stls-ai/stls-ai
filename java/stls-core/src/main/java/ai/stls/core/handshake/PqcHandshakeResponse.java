package ai.stls.core.handshake;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Port of PQCHandshakeResponse in python/stls-core
 * (stls_core_handshake_pqc.py) and node/stls-core (handshake-pqc.ts).
 */
public record PqcHandshakeResponse(
        @JsonProperty("session_id") String sessionId,
        @JsonProperty("kid") String kid,
        /**
         * HMAC-SHA256(proof_key, session_id‖kid‖protocol‖encryption‖hmac‖
         * key_derivation‖nonce), base64, proof_key itself HKDF-derived
         * from session_key (see
         * {@link ai.stls.core.crypto.HandshakeProof}, issue #36).
         */
        @JsonProperty("proof") String proof,
        /** Server's X25519 public key, 32 bytes base64. */
        @JsonProperty("server_x25519_public_key") String serverX25519PublicKey,
        /** ML-KEM-768 ciphertext, base64. */
        @JsonProperty("mlkem_ciphertext") String mlkemCiphertext,
        @JsonProperty("protocol") String protocol,
        @JsonProperty("encryption") String encryption,
        @JsonProperty("hmac") String hmac,
        @JsonProperty("key_derivation") String keyDerivation) {
}

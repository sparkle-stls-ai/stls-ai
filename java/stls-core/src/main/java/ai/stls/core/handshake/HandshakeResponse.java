package ai.stls.core.handshake;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Port of HandshakeResponse in python/stls-core (stls_core_handshake.py)
 * and node/stls-core (handshake.ts).
 */
public record HandshakeResponse(
        @JsonProperty("session_id") String sessionId,
        @JsonProperty("kid") String kid,
        /**
         * HMAC-SHA256(proof_key, session_id‖kid‖protocol‖encryption‖hmac‖
         * key_derivation‖nonce), base64-encoded, where proof_key is
         * itself HKDF-derived from session_key (see
         * {@link ai.stls.core.crypto.HandshakeProof}, issue #36) —
         * binds every field below, not just the nonce.
         */
        @JsonProperty("proof") String proof,
        @JsonProperty("protocol") String protocol,
        @JsonProperty("encryption") String encryption,
        @JsonProperty("hmac") String hmac,
        @JsonProperty("key_derivation") String keyDerivation) {
}

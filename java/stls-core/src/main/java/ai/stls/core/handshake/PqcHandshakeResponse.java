package ai.stls.core.handshake;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.Map;

/**
 * Port of PQCHandshakeResponse in python/stls-core
 * (stls_core_handshake_pqc.py) and node/stls-core (handshake-pqc.ts).
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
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
        /** Negotiated STLS protocol version (issue #106) — the highest version both client and server declared support for, NOT simply echoed back. */
        @JsonProperty("protocol") String protocol,
        @JsonProperty("encryption") String encryption,
        @JsonProperty("hmac") String hmac,
        @JsonProperty("key_derivation") String keyDerivation,
        /**
         * Long-term identity signature(s) over this response's
         * transcript (issue #99), base64 per algorithm (e.g.
         * {@code {"ed25519": "...", "mldsa65": "..."}}). Empty if the
         * server has no signing key configured — see
         * {@link HandshakeIdentity#handshakeIdentityRequired} for
         * whether that's acceptable to the client.
         */
        @JsonProperty("identity_signatures") Map<String, String> identitySignatures) {

    /** Convenience constructor for callers/tests predating issue #99 — identitySignatures defaults to empty. */
    public PqcHandshakeResponse(
            String sessionId, String kid, String proof, String serverX25519PublicKey, String mlkemCiphertext,
            String protocol, String encryption, String hmac, String keyDerivation) {
        this(sessionId, kid, proof, serverX25519PublicKey, mlkemCiphertext, protocol, encryption, hmac,
                keyDerivation, Map.of());
    }
}

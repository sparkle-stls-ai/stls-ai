package ai.stls.core.crypto;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;

import static ai.stls.core.StlsCoreConstants.HKDF_INFO_PROOF;

/**
 * Computes the STLS handshake proof: HMAC-SHA256, keyed by a dedicated
 * HKDF-derived proof key (never the raw session key), over a
 * self-delimiting, length-prefixed concatenation of the handshake
 * response's own identity/algorithm fields and the nonce.
 *
 * Binding these fields (rather than just the nonce) means a party in a
 * position to tamper with the response in transit can no longer alter
 * session_id, kid, protocol or the declared algorithms without
 * invalidating the proof — closing the gap described in issue #36.
 *
 * Shared verbatim by both the standard and PQC handshake flows (not yet
 * ported — see ai.stls.core.handshake), on both the server and client
 * side. Must stay byte-compatible with python/stls-core's
 * compute_handshake_proof and node/stls-core's computeHandshakeProof
 * (crypto.ts).
 */
public final class HandshakeProof {

    private HandshakeProof() {
    }

    public static byte[] compute(
            byte[] sessionKey,
            String sessionId,
            String kid,
            String protocol,
            String encryption,
            String hmacAlgorithm,
            String keyDerivation,
            byte[] nonce) {
        byte[] proofKey = Hkdf.expand(sessionKey, HKDF_INFO_PROOF, 32);

        ByteArrayOutputStream input = new ByteArrayOutputStream();
        for (String field : new String[] {sessionId, kid, protocol, encryption, hmacAlgorithm, keyDerivation}) {
            byte[] fieldBytes = field.getBytes(StandardCharsets.UTF_8);
            input.write((fieldBytes.length >>> 8) & 0xFF);
            input.write(fieldBytes.length & 0xFF);
            input.writeBytes(fieldBytes);
        }
        input.writeBytes(nonce);

        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(proofKey, "HmacSHA256"));
            return mac.doFinal(input.toByteArray());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 not available", e);
        }
    }
}

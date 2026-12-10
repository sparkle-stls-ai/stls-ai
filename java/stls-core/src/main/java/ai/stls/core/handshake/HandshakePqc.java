package ai.stls.core.handshake;

import ai.stls.core.crypto.HandshakeProof;
import ai.stls.core.crypto.StlsDirection;
import ai.stls.core.providers.pqc.PqcCrypto;
import ai.stls.core.session.SessionCache;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;

import java.security.MessageDigest;
import java.util.Base64;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

import static ai.stls.core.StlsCoreConstants.STLS_VERSION;

/**
 * STLS handshake with hybrid X25519 + ML-KEM-768 key agreement. A
 * dedicated flow (distinct from the standard handshake in
 * {@link Handshake}), active when {@code KEY_PROVIDER_NAME=pqc}. See
 * the diagram in python/stls-core's stls_core_handshake_pqc.py for the
 * full client/server flow.
 *
 * Port of python/stls-core's stls_core_handshake_pqc.py and
 * node/stls-core's handshake-pqc.ts.
 *
 * Like {@link Handshake#performHandshake}, {@link #performPqcHandshake}
 * completes exceptionally with a {@code CompletionException} wrapping
 * the {@link PqcHandshakeError} — see that method's own Javadoc for how
 * to unwrap it.
 */
public final class HandshakePqc {

    private HandshakePqc() {
    }

    /**
     * Unlike {@link Handshake#performHandshake}, this does not require a
     * {@code KeySessionProvider}: the session_key is derived locally via
     * the KEM, with no external service.
     */
    public static CompletableFuture<PqcHandshakeResponse> performPqcHandshake(
            PqcHandshakeRequest request, SessionCache sessionCache, StlsDirection direction) {
        byte[] nonce;
        try {
            nonce = Base64.getDecoder().decode(request.nonce());
        } catch (IllegalArgumentException e) {
            return CompletableFuture.failedFuture(
                    new PqcHandshakeError("Nonce is not valid base64: " + e.getMessage(), -32600));
        }
        if (nonce.length < 16) {
            return CompletableFuture.failedFuture(
                    new PqcHandshakeError("Nonce too short: " + nonce.length + " bytes (minimum 16)", -32600));
        }

        byte[] clientX25519Pub;
        try {
            clientX25519Pub = Base64.getDecoder().decode(request.x25519PublicKey());
        } catch (IllegalArgumentException e) {
            return CompletableFuture.failedFuture(
                    new PqcHandshakeError("x25519_public_key is not valid base64: " + e.getMessage(), -32600));
        }
        if (clientX25519Pub.length != 32) {
            return CompletableFuture.failedFuture(new PqcHandshakeError(
                    "x25519_public_key must be 32 bytes, got " + clientX25519Pub.length, -32600));
        }

        byte[] clientMlkemPub;
        try {
            clientMlkemPub = Base64.getDecoder().decode(request.mlkemPublicKey());
        } catch (IllegalArgumentException e) {
            return CompletableFuture.failedFuture(
                    new PqcHandshakeError("mlkem_public_key is not valid base64: " + e.getMessage(), -32600));
        }

        String sessionId = UUID.randomUUID().toString();
        String kid = UUID.randomUUID().toString(); // PQC kid = fresh UUID, distinct per session

        PqcCrypto.X25519KeyPair serverX25519;
        byte[] x25519Secret;
        PqcCrypto.MlkemEncapsulation mlkemResult;
        try {
            serverX25519 = PqcCrypto.x25519GenerateKeypair();
            x25519Secret = PqcCrypto.x25519Exchange(serverX25519.privateKey(), clientX25519Pub);
            mlkemResult = PqcCrypto.mlkemEncap(clientMlkemPub);
        } catch (RuntimeException e) {
            return CompletableFuture.failedFuture(new PqcHandshakeError("KEM key agreement failed: " + e.getMessage()));
        }

        byte[] sessionKey;
        try {
            sessionKey = PqcCrypto.deriveHybridKey(x25519Secret, mlkemResult.sharedSecret(), nonce);
        } catch (RuntimeException e) {
            return CompletableFuture.failedFuture(new PqcHandshakeError("HKDF derivation failed: " + e.getMessage()));
        }

        String protocol = STLS_VERSION;
        String encryption = "AES-256-GCM";
        String hmac = "HMAC-SHA256";
        String keyDerivation = "HKDF-SHA256+X25519+ML-KEM-768";

        // Computed from the response's own declared fields (not just the
        // nonce) before building the response itself, so the proof binds
        // exactly what gets sent — see issue #36.
        // server_x25519_public_key/mlkem_ciphertext don't need to be in
        // the proof input: tampering with either already makes the
        // client derive a different session_key via its own KEM
        // computation, which the proof check catches regardless.
        byte[] proofBytes = HandshakeProof.compute(
                sessionKey, sessionId, kid, protocol, encryption, hmac, keyDerivation, nonce);
        String proof = Base64.getEncoder().encodeToString(proofBytes);

        PqcHandshakeResponse response = new PqcHandshakeResponse(
                sessionId, kid, proof,
                Base64.getEncoder().encodeToString(serverX25519.publicKey()),
                Base64.getEncoder().encodeToString(mlkemResult.ciphertext()),
                protocol, encryption, hmac, keyDerivation);

        return sessionCache.put(sessionId, kid, sessionKey, direction)
                .handle((v, error) -> {
                    if (error != null) {
                        throw new PqcHandshakeError("Error registering the session in the cache: " + rootMessage(error));
                    }
                    return response;
                });
    }

    /** Client-side counterpart of {@link #performPqcHandshake}: derives the same session_key from the response. */
    public static byte[] deriveSessionKeyClient(
            byte[] clientX25519PrivateKeyBytes,
            MLKEMPrivateKeyParameters clientMlkemPrivateKey,
            PqcHandshakeResponse response,
            String nonce) {
        byte[] nonceBytes = Base64.getDecoder().decode(nonce);
        byte[] serverX25519Pub = Base64.getDecoder().decode(response.serverX25519PublicKey());
        byte[] mlkemCiphertext = Base64.getDecoder().decode(response.mlkemCiphertext());

        byte[] x25519Secret = PqcCrypto.x25519Exchange(clientX25519PrivateKeyBytes, serverX25519Pub);
        byte[] mlkemSecret = PqcCrypto.mlkemDecap(clientMlkemPrivateKey, mlkemCiphertext);

        return PqcCrypto.deriveHybridKey(x25519Secret, mlkemSecret, nonceBytes);
    }

    /**
     * Verifies, on the client side, that the server derived the same
     * session_key AND that session_id, kid, protocol and the declared
     * algorithm fields were not altered in transit (issue #36).
     */
    public static boolean verifyPqcHandshakeProof(byte[] sessionKey, String nonce, PqcHandshakeResponse response) {
        byte[] nonceBytes = Base64.getDecoder().decode(nonce);
        byte[] expected = HandshakeProof.compute(
                sessionKey, response.sessionId(), response.kid(), response.protocol(),
                response.encryption(), response.hmac(), response.keyDerivation(), nonceBytes);
        byte[] received = Base64.getDecoder().decode(response.proof());

        if (expected.length != received.length) {
            return false;
        }
        return MessageDigest.isEqual(expected, received);
    }

    private static String rootMessage(Throwable t) {
        Throwable cause = t instanceof java.util.concurrent.CompletionException && t.getCause() != null ? t.getCause() : t;
        return cause.getMessage();
    }
}

package ai.stls.core.handshake;

import ai.stls.core.crypto.HandshakeProof;
import ai.stls.core.crypto.StlsDirection;
import ai.stls.core.providers.pqc.PqcCrypto;
import ai.stls.core.session.SessionCache;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;

import java.security.MessageDigest;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

import static ai.stls.core.StlsCoreConstants.STLS_VERSION;
import static ai.stls.core.StlsCoreConstants.STLS_VERSION_2_0;
import static ai.stls.core.StlsCoreConstants.SUPPORTED_PROTOCOL_VERSIONS;

/**
 * STLS handshake with hybrid X25519 + ML-KEM-768 key agreement. A
 * dedicated flow (distinct from the standard handshake in
 * {@link Handshake}), active when {@code KEY_PROVIDER_NAME=pqc}. See
 * the diagram in python/stls-core's stls_core_handshake_pqc.py for the
 * full client/server flow.
 *
 * Issues #99/#106 — what the HMAC proof above DOESN'T cover:
 * {@link HandshakeProof#compute} is keyed from the sessionKey itself,
 * which an active two-sided MITM derives honestly on BOTH legs it runs
 * (one toward the real client, one toward the real server) — it proves
 * mutual possession of a key, not WHICH party the client is really
 * talking to. {@link #performPqcHandshake} additionally negotiates a
 * protocol version ({@code request.supportedProtocols}, issue #106)
 * and, if an identitySigner is configured (issue #99 — see
 * {@link HandshakeIdentity}), signs the response's transcript with a
 * long-term identity key. The client verifies that signature via
 * {@link #verifyPqcHandshakeIdentity} in
 * {@link ClientHandshake#performPqcClientHandshake} — THAT is what
 * actually closes the MITM gap; the HMAC proof still only protects
 * against passive tampering, exactly as before.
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

    /** Convenience overload for callers predating issue #99 — identitySigner resolves via {@link StaticPinnedKeySigner#fromEnv}. */
    public static CompletableFuture<PqcHandshakeResponse> performPqcHandshake(
            PqcHandshakeRequest request, SessionCache sessionCache, StlsDirection direction) {
        return performPqcHandshake(request, sessionCache, direction, null);
    }

    /**
     * Unlike {@link Handshake#performHandshake}, this does not require a
     * {@code KeySessionProvider}: the session_key is derived locally via
     * the KEM, with no external service.
     *
     * @param identitySigner issue #99: signs the response's transcript
     *                       with a long-term identity key. null (default)
     *                       reads {@link StaticPinnedKeySigner#fromEnv}
     *                       — if neither signing-key env var is set,
     *                       that resolves to empty too, and no
     *                       signature is added unless
     *                       {@code STLS_HANDSHAKE_IDENTITY_REQUIRED=true},
     *                       in which case the handshake is refused
     *                       instead of proceeding unauthenticated.
     */
    public static CompletableFuture<PqcHandshakeResponse> performPqcHandshake(
            PqcHandshakeRequest request, SessionCache sessionCache, StlsDirection direction,
            HandshakeIdentitySigner identitySigner) {
        HandshakeIdentitySigner signer = identitySigner != null
                ? identitySigner
                : StaticPinnedKeySigner.fromEnv().orElse(null);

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

        // ── Negotiate the protocol version (issue #106) ─────────────────
        // supportedProtocols absent (null) means an old, pre-#106 client
        // — treat it as supporting ONLY its legacy `protocol` value,
        // never silently upgraded to this build's full capability list.
        List<String> clientVersions = request.supportedProtocols() != null
                ? request.supportedProtocols()
                : List.of(request.protocol());
        String negotiatedProtocol = null;
        for (int i = SUPPORTED_PROTOCOL_VERSIONS.size() - 1; i >= 0; i--) { // highest first
            String candidate = SUPPORTED_PROTOCOL_VERSIONS.get(i);
            if (clientVersions.contains(candidate)) {
                negotiatedProtocol = candidate;
                break;
            }
        }
        if (negotiatedProtocol == null) {
            return CompletableFuture.failedFuture(new PqcHandshakeError(
                    "No protocol version in common: client supports " + clientVersions
                            + ", server supports " + SUPPORTED_PROTOCOL_VERSIONS, -32600));
        }
        if (HandshakeIdentity.handshakeIdentityRequired() && !negotiatedProtocol.equals(STLS_VERSION_2_0)) {
            return CompletableFuture.failedFuture(new PqcHandshakeError(
                    "STLS_HANDSHAKE_IDENTITY_REQUIRED is set but negotiated protocol is '" + negotiatedProtocol
                            + "' (client supports " + clientVersions + ") — refusing to fall back to the "
                            + "unauthenticated '" + STLS_VERSION + "' scheme", -32600));
        }
        if (HandshakeIdentity.handshakeIdentityRequired() && signer == null) {
            return CompletableFuture.failedFuture(new PqcHandshakeError(
                    "STLS_HANDSHAKE_IDENTITY_REQUIRED is set but no identitySigner is configured on this server"));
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

        String encryption = "AES-256-GCM";
        String hmac = "HMAC-SHA256";
        String keyDerivation = "HKDF-SHA256+X25519+ML-KEM-768";
        byte[] serverX25519PublicKeyBytes = serverX25519.publicKey();
        byte[] mlkemCiphertextBytes = mlkemResult.ciphertext();

        // Computed from the response's own declared fields (not just the
        // nonce) before building the response itself, so the proof binds
        // exactly what gets sent — see issue #36.
        // server_x25519_public_key/mlkem_ciphertext don't need to be in
        // the proof input: tampering with either already makes the
        // client derive a different session_key via its own KEM
        // computation, which the proof check catches regardless.
        byte[] proofBytes = HandshakeProof.compute(
                sessionKey, sessionId, kid, negotiatedProtocol, encryption, hmac, keyDerivation, nonce);
        String proof = Base64.getEncoder().encodeToString(proofBytes);

        // ── Long-term identity signature (issue #99) ─────────────────────
        // Covers the KEM output (serverX25519PublicKeyBytes,
        // mlkemCiphertextBytes) too, unlike the HMAC proof above — see
        // HandshakeIdentity.buildHandshakeIdentityTranscript()'s own
        // Javadoc for why that's required to actually defeat a
        // two-sided MITM.
        Map<String, String> identitySignatures = Map.of();
        if (signer != null) {
            byte[] transcript = HandshakeIdentity.buildHandshakeIdentityTranscript(
                    sessionId, kid, negotiatedProtocol, encryption, hmac, keyDerivation,
                    nonce, serverX25519PublicKeyBytes, mlkemCiphertextBytes);
            identitySignatures = signer.sign(transcript);
        }

        PqcHandshakeResponse response = new PqcHandshakeResponse(
                sessionId, kid, proof,
                Base64.getEncoder().encodeToString(serverX25519PublicKeyBytes),
                Base64.getEncoder().encodeToString(mlkemCiphertextBytes),
                negotiatedProtocol, encryption, hmac, keyDerivation, identitySignatures);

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

    /**
     * Verifies, on the client side, the server's long-term identity
     * signature over this response (issue #99) — closes the
     * active-MITM gap {@link #verifyPqcHandshakeProof} cannot close
     * (see that method's and
     * {@link HandshakeIdentity#buildHandshakeIdentityTranscript}'s
     * Javadoc for why).
     *
     * Unlike {@link #verifyPqcHandshakeProof}, this ALSO covers
     * serverX25519PublicKey and mlkemCiphertext — required for the
     * signature to mean anything against a two-sided MITM.
     *
     * Returns true if identityVerifier is null (nothing configured to
     * check against — caller decides via
     * {@link HandshakeIdentity#handshakeIdentityRequired} whether
     * that's acceptable) or if every signature it requires verifies.
     * Returns false if a verifier is configured and verification
     * fails, or if the response negotiated a protocol below 2.0 while
     * a verifier IS configured (a verifier being configured at all
     * means this client wants the authenticated scheme — a server
     * that negotiated the old one anyway is treated as suspicious,
     * not merely old).
     */
    public static boolean verifyPqcHandshakeIdentity(
            PqcHandshakeResponse response, String nonce, HandshakeIdentityVerifier identityVerifier) {
        if (identityVerifier == null) {
            return true;
        }
        if (!response.protocol().equals(STLS_VERSION_2_0)) {
            return false;
        }
        byte[] nonceBytes = Base64.getDecoder().decode(nonce);
        byte[] serverX25519Pub = Base64.getDecoder().decode(response.serverX25519PublicKey());
        byte[] mlkemCt = Base64.getDecoder().decode(response.mlkemCiphertext());
        byte[] transcript = HandshakeIdentity.buildHandshakeIdentityTranscript(
                response.sessionId(), response.kid(), response.protocol(), response.encryption(),
                response.hmac(), response.keyDerivation(), nonceBytes, serverX25519Pub, mlkemCt);
        return identityVerifier.verify(transcript, response.identitySignatures());
    }

    private static String rootMessage(Throwable t) {
        Throwable cause = t instanceof java.util.concurrent.CompletionException && t.getCause() != null ? t.getCause() : t;
        return cause.getMessage();
    }
}

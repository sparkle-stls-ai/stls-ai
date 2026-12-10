package ai.stls.core.handshake;

import ai.stls.core.crypto.HandshakeProof;
import ai.stls.core.crypto.StlsDirection;
import ai.stls.core.providers.KeySessionProvider;
import ai.stls.core.session.SessionCache;

import java.security.MessageDigest;
import java.util.Base64;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;

import static ai.stls.core.StlsCoreConstants.STLS_VERSION;

/**
 * STLS handshake with proof-of-key-possession via an HMAC
 * challenge/response. The key never travels over the wire — see the
 * diagram in python/stls-core's stls_core_handshake.py for the full
 * flow.
 *
 * The proof binds session_id, kid, protocol and the declared algorithm
 * fields (not just the nonce), keyed by a dedicated HKDF-derived proof
 * key — see {@link HandshakeProof} and issue #36.
 *
 * Port of python/stls-core's stls_core_handshake.py and node/stls-core's
 * handshake.ts ({@code performHandshake}/{@code verifyHandshakeProof}).
 * The PQC variant (stls_core_handshake_pqc.py / handshake-pqc.ts) is not
 * ported yet — see ai.stls.core.providers.pqc.
 *
 * {@link #performHandshake} returns a {@link CompletableFuture}: on
 * failure it completes exceptionally with a {@link CompletionException}
 * whose {@link Throwable#getCause()} is the {@link HandshakeError} —
 * standard {@code CompletableFuture} behavior, unlike Python/Node where
 * the handshake functions throw/reject with the error directly. Unwrap
 * via {@code getCause()} (or {@code future.join()}'s own unchecked
 * {@code CompletionException}, whose cause is the same thing).
 */
public final class Handshake {

    private Handshake() {
    }

    /**
     * Runs the server side of the STLS handshake. Called by the route
     * handler for {@code POST /stls/handshake} when this process acts
     * as the STLS server.
     */
    public static CompletableFuture<HandshakeResponse> performHandshake(
            HandshakeRequest request,
            KeySessionProvider keySessionProvider,
            SessionCache sessionCache,
            StlsDirection direction) {
        byte[] nonce;
        try {
            nonce = Base64.getDecoder().decode(request.nonce());
        } catch (IllegalArgumentException e) {
            return CompletableFuture.failedFuture(
                    new HandshakeError("Nonce is not valid base64: " + e.getMessage(), -32600));
        }
        if (nonce.length < 16) {
            return CompletableFuture.failedFuture(
                    new HandshakeError("Nonce too short: " + nonce.length + " bytes (minimum 16)", -32600));
        }

        String sessionId = UUID.randomUUID().toString();
        byte[] nonceFinal = nonce;

        return keySessionProvider.getSessionKeyIdentifier(request.kid())
                .handle((kid, error) -> {
                    if (error != null) {
                        throw new HandshakeError("Error retrieving the kid: " + rootMessage(error));
                    }
                    if (kid == null || kid.isEmpty()) {
                        throw new HandshakeError("getSessionKeyIdentifier() returned an empty string");
                    }
                    return kid;
                })
                .thenCompose(kid -> keySessionProvider.getSessionKeyData(kid)
                        .handle((sessionKey, error) -> {
                            if (error != null) {
                                throw new HandshakeError("Error retrieving the session key (kid=" + kid + "): " + rootMessage(error));
                            }
                            if (sessionKey == null || sessionKey.length == 0) {
                                throw new HandshakeError("Empty session key");
                            }

                            String protocol = STLS_VERSION;
                            String encryption = "AES-256-GCM";
                            String hmac = "HMAC-SHA256";
                            String keyDerivation = "HKDF-Expand-SHA256";

                            // Computed from the response's own declared fields (not just the
                            // nonce) before building the response itself, so the proof binds
                            // exactly what gets sent — see issue #36.
                            byte[] proofBytes = HandshakeProof.compute(
                                    sessionKey, sessionId, kid, protocol, encryption, hmac, keyDerivation, nonceFinal);
                            String proof = Base64.getEncoder().encodeToString(proofBytes);

                            HandshakeResponse response = new HandshakeResponse(
                                    sessionId, kid, proof, protocol, encryption, hmac, keyDerivation);

                            return sessionCache.put(sessionId, kid, sessionKey, direction)
                                    .handle((v, putError) -> {
                                        if (putError != null) {
                                            throw new HandshakeError("Error registering the session in the cache: " + rootMessage(putError));
                                        }
                                        return response;
                                    });
                        })
                        .thenCompose(stage -> stage));
    }

    /**
     * Verifies, on the client side, that the server holds the same key —
     * without the key ever having crossed the wire — AND that
     * session_id, kid, protocol and the declared algorithm fields were
     * not altered in transit (issue #36). Recomputes the proof over the
     * fields actually present on the received {@code response}, via the
     * same {@link HandshakeProof#compute} the server used.
     */
    public static boolean verifyHandshakeProof(byte[] sessionKey, String nonce, HandshakeResponse response) {
        byte[] nonceBytes = Base64.getDecoder().decode(nonce);
        byte[] expectedProof = HandshakeProof.compute(
                sessionKey, response.sessionId(), response.kid(), response.protocol(),
                response.encryption(), response.hmac(), response.keyDerivation(), nonceBytes);
        byte[] receivedProof = Base64.getDecoder().decode(response.proof());

        if (expectedProof.length != receivedProof.length) {
            return false;
        }
        return MessageDigest.isEqual(expectedProof, receivedProof);
    }

    private static String rootMessage(Throwable t) {
        Throwable cause = t instanceof CompletionException && t.getCause() != null ? t.getCause() : t;
        return cause.getMessage();
    }
}

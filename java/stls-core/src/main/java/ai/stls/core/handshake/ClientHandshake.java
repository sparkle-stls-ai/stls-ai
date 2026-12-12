package ai.stls.core.handshake;

import ai.stls.core.crypto.StlsTransport;
import ai.stls.core.httpretry.HttpRetry;
import ai.stls.core.providers.pqc.KeyProviderClientPqc;
import ai.stls.core.providers.pqc.KeySessionProviderPqc;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Base64;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;

import static ai.stls.core.StlsCoreConstants.HANDSHAKE_PATH;
import static ai.stls.core.StlsCoreConstants.HANDSHAKE_PQC_PATH;

/**
 * Client-side STLS handshake: generic over the STLS protocol itself
 * (base/arqit pre-shared-key handshake, and the PQC KEM handshake), with
 * no knowledge of any particular application protocol (MCP, A2A, ...)
 * built on top of it — same scope as node/stls-core's
 * {@code client-handshake.ts} and python/stls-core's
 * {@code stls_core_client_handshake.py}, of which this is a port.
 *
 * Uses {@code java.net.http.HttpClient} (JDK 11+, no extra dependency)
 * instead of a third-party HTTP library, matching this port's
 * standard-library-first approach.
 *
 * Both {@link #performClientHandshake} and {@link #performPqcClientHandshake}
 * complete exceptionally with a {@link CompletionException} whose
 * {@link Throwable#getCause()} is a {@link StlsHandshakeFailed} — same
 * {@code CompletableFuture} convention as {@link Handshake#performHandshake}
 * and {@link HandshakePqc#performPqcHandshake}.
 */
public final class ClientHandshake {

    private static final ObjectMapper JSON = new ObjectMapper();

    private ClientHandshake() {
    }

    /** Raised when the HTTP handshake fails or the server's proof of possession doesn't check out. */
    public static final class StlsHandshakeFailed extends RuntimeException {
        public StlsHandshakeFailed(String message) {
            super(message);
        }

        public StlsHandshakeFailed(String message, Throwable cause) {
            super(message, cause);
        }
    }

    /** A ready STLS session: {@code sessionId} for the {@code X-STLS-Session-ID} header, and a ready {@link StlsTransport}. */
    public record StlsClientSession(String sessionId, String kid, StlsTransport transport) {
    }

    // -------------------------------------------------------------------
    // performClientHandshake() — standard (base / arqit)
    // -------------------------------------------------------------------

    /**
     * Performs the STLS handshake against the server and returns a ready
     * session. The session key is never transmitted: the handshake only
     * proves mutual possession via an HMAC proof.
     *
     * Low-level primitive: the caller must already hold {@code sessionKey}
     * (e.g. resolved from its own {@code KeySessionProvider}).
     *
     * Completes exceptionally with a {@link StlsHandshakeFailed} (wrapped
     * in a {@link CompletionException}) if the HTTP handshake fails, or if
     * the proof returned by the server doesn't match the client's session
     * key (the server doesn't hold the same key — possible attack or
     * misconfiguration).
     */
    public static CompletableFuture<StlsClientSession> performClientHandshake(
            String baseUrl, byte[] sessionKey, PerformClientHandshakeOptions options) {

        String handshakePath = options.handshakePath() != null ? options.handshakePath() : HANDSHAKE_PATH;
        HttpClient httpClient = options.httpClient() != null ? options.httpClient() : HttpClient.newHttpClient();
        HandshakeRequest request = HandshakeRequest.generate(options.clientId(), options.kid());
        String url = stripTrailingSlash(baseUrl) + handshakePath;

        HttpRequest httpRequest;
        try {
            httpRequest = postJson(url, JSON.writeValueAsString(request));
        } catch (Exception e) {
            return CompletableFuture.failedFuture(
                    new StlsHandshakeFailed("Failed to serialize handshake request: " + e.getMessage(), e));
        }

        return HttpRetry.sendWithRetry(
                        () -> httpClient.sendAsync(httpRequest, HttpResponse.BodyHandlers.ofString()),
                        "performClientHandshake")
                .handle((response, error) -> {
                    if (error != null) {
                        throw new StlsHandshakeFailed(
                                "Handshake HTTP request failed against " + url + ": " + rootMessage(error), error);
                    }
                    return response;
                })
                .thenApply(response -> {
                    if (response.statusCode() != 200) {
                        throw new StlsHandshakeFailed(
                                "Handshake rejected by the server (status=" + response.statusCode() + "): " + response.body());
                    }

                    HandshakeResponse handshakeResponse;
                    try {
                        handshakeResponse = JSON.readValue(response.body(), HandshakeResponse.class);
                    } catch (Exception e) {
                        throw new StlsHandshakeFailed("Invalid handshake response: " + e.getMessage(), e);
                    }

                    if (!Handshake.verifyHandshakeProof(sessionKey, request.nonce(), handshakeResponse)) {
                        throw new StlsHandshakeFailed(
                                "Proof of possession invalid — the server does not appear to hold the same " +
                                        "session key as the client. Handshake rejected for safety.");
                    }

                    StlsTransport transport = new StlsTransport(sessionKey, handshakeResponse.sessionId(), options.direction());
                    return new StlsClientSession(handshakeResponse.sessionId(), handshakeResponse.kid(), transport);
                });
    }

    // -------------------------------------------------------------------
    // performPqcClientHandshake() — X25519 + ML-KEM-768
    // -------------------------------------------------------------------

    /**
     * Performs the PQC STLS handshake against the server. Unlike
     * {@link #performClientHandshake}, no pre-shared session key is
     * needed: keypairs are generated client-side, sent to the server, and
     * the session key is derived locally via the KEM exchange (X25519 DH +
     * ML-KEM-768 decap) — entirely inside this method; the ephemeral KEM
     * private key material never leaves {@link KeySessionProviderPqc} (see
     * its own {@code deriveSessionKey()}).
     */
    public static CompletableFuture<StlsClientSession> performPqcClientHandshake(
            String baseUrl, PerformPqcClientHandshakeOptions options) {

        String handshakePath = options.handshakePath() != null ? options.handshakePath() : HANDSHAKE_PQC_PATH;
        HttpClient httpClient = options.httpClient() != null ? options.httpClient() : HttpClient.newHttpClient();
        HandshakeIdentityVerifier identityVerifier = options.identityVerifier() != null
                ? options.identityVerifier()
                : StaticPinnedKeyVerifier.fromEnv().orElse(null);

        // 1. Generate X25519 + ML-KEM-768 keypairs client-side.
        KeyProviderClientPqc pqcClient = new KeyProviderClientPqc();
        pqcClient.start().join();

        CompletableFuture<StlsClientSession> result;
        try {
            // 2. Build the request with the client's public keys.
            PqcHandshakeRequest request = PqcHandshakeRequest.generate(
                    options.clientId(), pqcClient.x25519PublicKey(), pqcClient.mlkemPublicKey());
            String nonce = request.nonce();
            String url = stripTrailingSlash(baseUrl) + handshakePath;

            HttpRequest httpRequest;
            try {
                httpRequest = postJson(url, JSON.writeValueAsString(request));
            } catch (Exception e) {
                throw new StlsHandshakeFailed("Failed to serialize PQC handshake request: " + e.getMessage(), e);
            }

            // 3. POST to the server.
            result = HttpRetry.sendWithRetry(
                            () -> httpClient.sendAsync(httpRequest, HttpResponse.BodyHandlers.ofString()),
                            "performPqcClientHandshake")
                    .handle((response, error) -> {
                        if (error != null) {
                            throw new StlsHandshakeFailed(
                                    "PQC handshake HTTP request failed against " + url + ": " + rootMessage(error), error);
                        }
                        return response;
                    })
                    .thenApply(response -> {
                        if (response.statusCode() != 200) {
                            throw new StlsHandshakeFailed(
                                    "PQC handshake rejected by the server (status=" + response.statusCode() + "): " + response.body());
                        }

                        PqcHandshakeResponse pqcResponse;
                        try {
                            pqcResponse = JSON.readValue(response.body(), PqcHandshakeResponse.class);
                        } catch (Exception e) {
                            throw new StlsHandshakeFailed("Invalid PqcHandshakeResponse: " + e.getMessage(), e);
                        }

                        // 4. Derive the session key via the KEM (X25519 DH + ML-KEM decap, then
                        //    HKDF) — entirely inside KeySessionProviderPqc, never touching its
                        //    private fields directly.
                        KeySessionProviderPqc session = (KeySessionProviderPqc) pqcClient.createProviderSession();
                        byte[] sessionKey;
                        try {
                            sessionKey = session.deriveSessionKey(
                                    Base64.getDecoder().decode(pqcResponse.serverX25519PublicKey()),
                                    Base64.getDecoder().decode(pqcResponse.mlkemCiphertext()),
                                    Base64.getDecoder().decode(nonce));
                        } catch (RuntimeException e) {
                            throw new StlsHandshakeFailed("PQC session_key derivation failed: " + e.getMessage(), e);
                        }

                        // 5. Verify the server's proof — mutual proof of possession.
                        if (!HandshakePqc.verifyPqcHandshakeProof(sessionKey, nonce, pqcResponse)) {
                            throw new StlsHandshakeFailed(
                                    "PQC proof of possession invalid — the server did not derive the same " +
                                            "session_key. Possible attack or misconfiguration. Handshake rejected for safety.");
                        }

                        // 5b. Verify the server's long-term identity signature (issue #99) —
                        // closes the active-MITM gap the proof above cannot close (see
                        // HandshakePqc.verifyPqcHandshakeIdentity()'s Javadoc). Fails closed
                        // only if a verifier is actually configured, OR if REQUIRED is set —
                        // an unconfigured client with REQUIRED unset keeps today's behavior
                        // exactly (no verifier, no check, same as before #99).
                        if (!HandshakePqc.verifyPqcHandshakeIdentity(pqcResponse, nonce, identityVerifier)) {
                            throw new StlsHandshakeFailed(
                                    "Server's long-term identity signature is missing or invalid — " +
                                            "possible active MITM. Handshake rejected for safety.");
                        }
                        if (identityVerifier == null && HandshakeIdentity.handshakeIdentityRequired()) {
                            throw new StlsHandshakeFailed(
                                    "STLS_HANDSHAKE_IDENTITY_REQUIRED is set but this client has no trusted " +
                                            "key configured (STLS_HANDSHAKE_IDENTITY_TRUSTED_KEY_*)");
                        }

                        StlsTransport transport = new StlsTransport(sessionKey, pqcResponse.sessionId(), options.direction());
                        return new StlsClientSession(pqcResponse.sessionId(), pqcResponse.kid(), transport);
                    });
        } catch (RuntimeException e) {
            pqcClient.stop(); // best-effort zeroing of private keys
            return CompletableFuture.failedFuture(e);
        }

        return result.whenComplete((session, error) -> pqcClient.stop()); // best-effort zeroing of private keys
    }

    private static HttpRequest postJson(String url, String body) {
        return HttpRequest.newBuilder(URI.create(url))
                .header("content-type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();
    }

    private static String stripTrailingSlash(String url) {
        return url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
    }

    private static String rootMessage(Throwable t) {
        Throwable cause = t instanceof CompletionException && t.getCause() != null ? t.getCause() : t;
        return cause.getMessage();
    }
}

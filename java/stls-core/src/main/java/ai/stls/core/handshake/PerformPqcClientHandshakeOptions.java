package ai.stls.core.handshake;

import ai.stls.core.crypto.StlsDirection;

import java.net.http.HttpClient;

/**
 * Options for {@link ClientHandshake#performPqcClientHandshake}. Port of
 * the {@code options} parameter of {@code performPqcClientHandshake()} in
 * node/stls-core's client-handshake.ts.
 *
 * All fields but {@code clientId} are optional (null = use the default);
 * build with {@link #of(String)} and the {@code with*} methods.
 */
public record PerformPqcClientHandshakeOptions(
        String clientId,
        /** Defaults to {@link ai.stls.core.StlsCoreConstants#HANDSHAKE_PQC_PATH} when null. */
        String handshakePath,
        /** Defaults to a fresh {@code HttpClient.newHttpClient()} when null. */
        HttpClient httpClient,
        /** See {@link ai.stls.core.crypto.StlsTransport}'s own docstring on direction. */
        StlsDirection direction,
        /**
         * Issue #99: verifies the server's long-term identity signature.
         * null (default) reads {@link StaticPinnedKeyVerifier#fromEnv}
         * — if neither trusted-key env var is set, that resolves to
         * empty too, and no verification happens unless
         * {@code STLS_HANDSHAKE_IDENTITY_REQUIRED=true}, in which case
         * the handshake is refused instead of proceeding unauthenticated.
         */
        HandshakeIdentityVerifier identityVerifier) {

    public static PerformPqcClientHandshakeOptions of(String clientId) {
        return new PerformPqcClientHandshakeOptions(clientId, null, null, null, null);
    }

    public PerformPqcClientHandshakeOptions withHandshakePath(String handshakePath) {
        return new PerformPqcClientHandshakeOptions(clientId, handshakePath, httpClient, direction, identityVerifier);
    }

    public PerformPqcClientHandshakeOptions withHttpClient(HttpClient httpClient) {
        return new PerformPqcClientHandshakeOptions(clientId, handshakePath, httpClient, direction, identityVerifier);
    }

    public PerformPqcClientHandshakeOptions withDirection(StlsDirection direction) {
        return new PerformPqcClientHandshakeOptions(clientId, handshakePath, httpClient, direction, identityVerifier);
    }

    public PerformPqcClientHandshakeOptions withIdentityVerifier(HandshakeIdentityVerifier identityVerifier) {
        return new PerformPqcClientHandshakeOptions(clientId, handshakePath, httpClient, direction, identityVerifier);
    }
}

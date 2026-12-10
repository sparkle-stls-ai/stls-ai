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
        StlsDirection direction) {

    public static PerformPqcClientHandshakeOptions of(String clientId) {
        return new PerformPqcClientHandshakeOptions(clientId, null, null, null);
    }

    public PerformPqcClientHandshakeOptions withHandshakePath(String handshakePath) {
        return new PerformPqcClientHandshakeOptions(clientId, handshakePath, httpClient, direction);
    }

    public PerformPqcClientHandshakeOptions withHttpClient(HttpClient httpClient) {
        return new PerformPqcClientHandshakeOptions(clientId, handshakePath, httpClient, direction);
    }

    public PerformPqcClientHandshakeOptions withDirection(StlsDirection direction) {
        return new PerformPqcClientHandshakeOptions(clientId, handshakePath, httpClient, direction);
    }
}

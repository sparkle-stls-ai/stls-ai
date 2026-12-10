package ai.stls.core.handshake;

import ai.stls.core.crypto.StlsDirection;

import java.net.http.HttpClient;

/**
 * Options for {@link ClientHandshake#performClientHandshake}. Port of the
 * {@code options} parameter of {@code performClientHandshake()} in
 * node/stls-core's client-handshake.ts (and the keyword arguments of
 * python/stls-core's {@code perform_client_handshake()}).
 *
 * {@code kid}, {@code handshakePath}, {@code httpClient} and
 * {@code direction} are all optional (null = use the default); build with
 * {@link #of(String)} and the {@code with*} methods.
 */
public record PerformClientHandshakeOptions(
        String clientId,
        /** See {@link HandshakeRequest#kid}'s own docstring for why this exists. */
        String kid,
        /** Defaults to {@link ai.stls.core.StlsCoreConstants#HANDSHAKE_PATH} when null. */
        String handshakePath,
        /** Defaults to a fresh {@code HttpClient.newHttpClient()} when null. */
        HttpClient httpClient,
        /** See {@link ai.stls.core.crypto.StlsTransport}'s own docstring on direction. */
        StlsDirection direction) {

    public static PerformClientHandshakeOptions of(String clientId) {
        return new PerformClientHandshakeOptions(clientId, null, null, null, null);
    }

    public PerformClientHandshakeOptions withKid(String kid) {
        return new PerformClientHandshakeOptions(clientId, kid, handshakePath, httpClient, direction);
    }

    public PerformClientHandshakeOptions withHandshakePath(String handshakePath) {
        return new PerformClientHandshakeOptions(clientId, kid, handshakePath, httpClient, direction);
    }

    public PerformClientHandshakeOptions withHttpClient(HttpClient httpClient) {
        return new PerformClientHandshakeOptions(clientId, kid, handshakePath, httpClient, direction);
    }

    public PerformClientHandshakeOptions withDirection(StlsDirection direction) {
        return new PerformClientHandshakeOptions(clientId, kid, handshakePath, httpClient, direction);
    }
}

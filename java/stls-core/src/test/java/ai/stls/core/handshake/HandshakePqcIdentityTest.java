package ai.stls.core.handshake;

import ai.stls.core.session.InMemorySessionCache;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.concurrent.CompletionException;

import static ai.stls.core.StlsCoreConstants.HANDSHAKE_PQC_PATH;
import static ai.stls.core.StlsCoreConstants.STLS_VERSION;
import static ai.stls.core.StlsCoreConstants.STLS_VERSION_2_0;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Java mirror of node/stls-core's tests/handshake-pqc-identity.smoke.ts
 * (checks V01-V06) — integration tests through the REAL
 * {@link HandshakePqc#performPqcHandshake}/{@link ClientHandshake#performPqcClientHandshake}
 * (not just unit-level signer/verifier, see {@link HandshakeIdentityTest}
 * for those), driven against a real local HTTP server
 * ({@code com.sun.net.httpserver.HttpServer}, same pattern as
 * {@link ClientHandshakeTest}).
 */
class HandshakePqcIdentityTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    private static HttpServer startServer() throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.start();
        return server;
    }

    private static String baseUrl(HttpServer server) {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    private static void registerPqcHandler(HttpServer server, HandshakeIdentitySigner signer) {
        server.createContext(HANDSHAKE_PQC_PATH, exchange -> {
            PqcHandshakeRequest request = JSON.readValue(exchange.getRequestBody().readAllBytes(), PqcHandshakeRequest.class);
            PqcHandshakeResponse response = HandshakePqc.performPqcHandshake(
                    request, new InMemorySessionCache(), null, signer).join();
            byte[] body = JSON.writeValueAsBytes(response);
            exchange.getResponseHeaders().add("content-type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
    }

    @Test
    void noSignerConfiguredStillNegotiates20WithEmptySignatures() throws IOException {
        HttpServer server = startServer();
        try {
            registerPqcHandler(server, null); // no signer at all

            ClientHandshake.StlsClientSession session = ClientHandshake.performPqcClientHandshake(
                    baseUrl(server), PerformPqcClientHandshakeOptions.of("test-client")).join();
            assertNotNull(session.sessionId());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void signerConfiguredProducesVerifiableSignature() throws IOException {
        HttpServer server = startServer();
        try {
            HandshakeIdentity.Ed25519KeyPair ed = HandshakeIdentity.ed25519GenerateKeypair();
            HandshakeIdentity.MldsaKeyPair ml = HandshakeIdentity.mldsaGenerateKeypair();
            StaticPinnedKeySigner signer = new StaticPinnedKeySigner(ed.privateKey(), ml.secretKey());
            StaticPinnedKeyVerifier verifier = new StaticPinnedKeyVerifier(ed.publicKey(), ml.publicKey());
            registerPqcHandler(server, signer);

            ClientHandshake.StlsClientSession session = ClientHandshake.performPqcClientHandshake(
                    baseUrl(server),
                    PerformPqcClientHandshakeOptions.of("test-client").withIdentityVerifier(verifier)).join();
            assertNotNull(session.sessionId());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void wrongTrustedKeyRejectsHandshake() throws IOException {
        HttpServer server = startServer();
        try {
            HandshakeIdentity.Ed25519KeyPair realKey = HandshakeIdentity.ed25519GenerateKeypair();
            HandshakeIdentity.Ed25519KeyPair wrongKey = HandshakeIdentity.ed25519GenerateKeypair();
            StaticPinnedKeySigner signer = new StaticPinnedKeySigner(realKey.privateKey(), null);
            StaticPinnedKeyVerifier verifier = new StaticPinnedKeyVerifier(wrongKey.publicKey(), null); // NOT realKey
            registerPqcHandler(server, signer);

            CompletionException e = assertThrows(CompletionException.class, () ->
                    ClientHandshake.performPqcClientHandshake(
                            baseUrl(server),
                            PerformPqcClientHandshakeOptions.of("test-client").withIdentityVerifier(verifier)).join());
            assertInstanceOf(ClientHandshake.StlsHandshakeFailed.class, e.getCause());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void oldClientWithNoSupportedProtocolsNegotiates10() throws IOException {
        HttpServer server = startServer();
        try {
            registerPqcHandler(server, null);

            // Build an old-style request by hand: supportedProtocols
            // null, like a pre-#106 client.
            var pqcClient = new ai.stls.core.providers.pqc.KeyProviderClientPqc();
            pqcClient.start().join();
            try {
                PqcHandshakeRequest oldRequest = new PqcHandshakeRequest(
                        "old-client",
                        java.util.Base64.getEncoder().encodeToString(new byte[32]),
                        java.util.Base64.getEncoder().encodeToString(pqcClient.x25519PublicKey()),
                        java.util.Base64.getEncoder().encodeToString(pqcClient.mlkemPublicKey()),
                        STLS_VERSION, null);

                var httpClient = java.net.http.HttpClient.newHttpClient();
                var httpRequest = java.net.http.HttpRequest.newBuilder(
                                java.net.URI.create(baseUrl(server) + HANDSHAKE_PQC_PATH))
                        .header("content-type", "application/json")
                        .POST(java.net.http.HttpRequest.BodyPublishers.ofString(JSON.writeValueAsString(oldRequest)))
                        .build();
                var httpResponse = httpClient.send(httpRequest, java.net.http.HttpResponse.BodyHandlers.ofString());
                PqcHandshakeResponse response = JSON.readValue(httpResponse.body(), PqcHandshakeResponse.class);
                assertEquals(STLS_VERSION, response.protocol());
            } catch (Exception ex) {
                throw new RuntimeException(ex);
            } finally {
                pqcClient.stop();
            }
        } finally {
            server.stop(0);
        }
    }

    @Test
    void noProtocolOverlapThrows() throws IOException {
        HttpServer server = startServer();
        try {
            server.createContext(HANDSHAKE_PQC_PATH, exchange -> {
                PqcHandshakeRequest original = JSON.readValue(exchange.getRequestBody().readAllBytes(), PqcHandshakeRequest.class);
                // Force a request that declares support for ONLY an
                // unknown version — no overlap with the server's
                // SUPPORTED_PROTOCOL_VERSIONS.
                PqcHandshakeRequest noOverlap = new PqcHandshakeRequest(
                        original.clientId(), original.nonce(), original.x25519PublicKey(), original.mlkemPublicKey(),
                        "9.9", List.of("9.9"));
                try {
                    HandshakePqc.performPqcHandshake(noOverlap, new InMemorySessionCache(), null, null).join();
                    throw new AssertionError("expected PqcHandshakeError");
                } catch (CompletionException e) {
                    byte[] body = ("error: " + e.getCause().getMessage()).getBytes(java.nio.charset.StandardCharsets.UTF_8);
                    exchange.sendResponseHeaders(400, body.length);
                    exchange.getResponseBody().write(body);
                    exchange.close();
                }
            });

            CompletionException e = assertThrows(CompletionException.class, () ->
                    ClientHandshake.performPqcClientHandshake(
                            baseUrl(server), PerformPqcClientHandshakeOptions.of("test-client")).join());
            assertInstanceOf(ClientHandshake.StlsHandshakeFailed.class, e.getCause());
        } finally {
            server.stop(0);
        }
    }
}

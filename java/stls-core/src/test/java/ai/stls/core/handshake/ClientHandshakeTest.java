package ai.stls.core.handshake;

import ai.stls.core.providers.KeySessionProvider;
import ai.stls.core.providers.base.KeyProviderClientBase;
import ai.stls.core.providers.base.KeyProviderServerBase;
import ai.stls.core.session.InMemorySessionCache;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.concurrent.CompletionException;

import static ai.stls.core.StlsCoreConstants.HANDSHAKE_PATH;
import static ai.stls.core.StlsCoreConstants.HANDSHAKE_PQC_PATH;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Java mirror of node/stls-core's client-handshake.ts coverage: drives
 * {@link ClientHandshake} against a real local HTTP server
 * ({@code com.sun.net.httpserver.HttpServer}, JDK built-in — no extra
 * test dependency), serving the same {@link Handshake}/{@link
 * HandshakePqc} server-side logic already covered by HandshakeTest/
 * HandshakePqcTest.
 */
class ClientHandshakeTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final SecureRandom RANDOM = new SecureRandom();

    private static HttpServer startServer() throws java.io.IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.start();
        return server;
    }

    private static String baseUrl(HttpServer server) {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @Test
    void standardHandshakeRoundTripWorks() throws java.io.IOException {
        HttpServer server = startServer();
        try {
            server.createContext(HANDSHAKE_PATH, exchange -> {
                HandshakeRequest request = JSON.readValue(exchange.getRequestBody().readAllBytes(), HandshakeRequest.class);
                KeySessionProvider serverSession = new KeyProviderServerBase().createProviderSession();
                HandshakeResponse response = Handshake.performHandshake(
                        request, serverSession, new InMemorySessionCache(), null).join();
                byte[] body = JSON.writeValueAsBytes(response);
                exchange.getResponseHeaders().add("content-type", "application/json");
                exchange.sendResponseHeaders(200, body.length);
                exchange.getResponseBody().write(body);
                exchange.close();
            });

            KeySessionProvider clientSession = new KeyProviderClientBase().createProviderSession();
            String kid = clientSession.getSessionKeyIdentifier(null).join();
            byte[] sessionKey = clientSession.getSessionKeyData(kid).join();

            ClientHandshake.StlsClientSession session = ClientHandshake.performClientHandshake(
                    baseUrl(server), sessionKey, PerformClientHandshakeOptions.of("test-client")).join();

            assertNotNull(session.sessionId());
            assertNotNull(session.kid());
            byte[] plaintext = "payload di test post-handshake".getBytes(StandardCharsets.UTF_8);
            assertArrayEquals(plaintext, session.transport().decrypt(session.transport().encrypt(plaintext)));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void standardHandshakeWithWrongKeyFailsProofCheck() throws java.io.IOException {
        HttpServer server = startServer();
        try {
            server.createContext(HANDSHAKE_PATH, exchange -> {
                HandshakeRequest request = JSON.readValue(exchange.getRequestBody().readAllBytes(), HandshakeRequest.class);
                KeySessionProvider serverSession = new KeyProviderServerBase().createProviderSession();
                HandshakeResponse response = Handshake.performHandshake(
                        request, serverSession, new InMemorySessionCache(), null).join();
                byte[] body = JSON.writeValueAsBytes(response);
                exchange.getResponseHeaders().add("content-type", "application/json");
                exchange.sendResponseHeaders(200, body.length);
                exchange.getResponseBody().write(body);
                exchange.close();
            });

            byte[] wrongKey = new byte[32];
            RANDOM.nextBytes(wrongKey);

            CompletionException e = assertThrows(CompletionException.class, () ->
                    ClientHandshake.performClientHandshake(
                            baseUrl(server), wrongKey, PerformClientHandshakeOptions.of("test-client")).join());
            assertInstanceOf(ClientHandshake.StlsHandshakeFailed.class, e.getCause());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void standardHandshakeNon2xxRaisesStlsHandshakeFailed() throws java.io.IOException {
        HttpServer server = startServer();
        try {
            // No context registered for HANDSHAKE_PATH -> HttpServer answers 404 itself.
            byte[] sessionKey = new byte[32];
            RANDOM.nextBytes(sessionKey);

            CompletionException e = assertThrows(CompletionException.class, () ->
                    ClientHandshake.performClientHandshake(
                            baseUrl(server), sessionKey, PerformClientHandshakeOptions.of("test-client")).join());
            assertInstanceOf(ClientHandshake.StlsHandshakeFailed.class, e.getCause());
            assertTrue(e.getCause().getMessage().contains("404"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void pqcHandshakeRoundTripWorks() throws java.io.IOException {
        HttpServer server = startServer();
        try {
            server.createContext(HANDSHAKE_PQC_PATH, exchange -> {
                PqcHandshakeRequest request = JSON.readValue(exchange.getRequestBody().readAllBytes(), PqcHandshakeRequest.class);
                PqcHandshakeResponse response = HandshakePqc.performPqcHandshake(
                        request, new InMemorySessionCache(), null).join();
                byte[] body = JSON.writeValueAsBytes(response);
                exchange.getResponseHeaders().add("content-type", "application/json");
                exchange.sendResponseHeaders(200, body.length);
                exchange.getResponseBody().write(body);
                exchange.close();
            });

            ClientHandshake.StlsClientSession session = ClientHandshake.performPqcClientHandshake(
                    baseUrl(server), PerformPqcClientHandshakeOptions.of("test-client")).join();

            assertNotNull(session.sessionId());
            assertNotNull(session.kid());
            byte[] plaintext = "pqc payload di test post-handshake".getBytes(StandardCharsets.UTF_8);
            assertArrayEquals(plaintext, session.transport().decrypt(session.transport().encrypt(plaintext)));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void pqcHandshakeInvalidResponseRaisesStlsHandshakeFailed() throws java.io.IOException {
        HttpServer server = startServer();
        try {
            server.createContext(HANDSHAKE_PQC_PATH, exchange -> {
                byte[] body = "not valid json".getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().add("content-type", "application/json");
                exchange.sendResponseHeaders(200, body.length);
                exchange.getResponseBody().write(body);
                exchange.close();
            });

            CompletionException e = assertThrows(CompletionException.class, () ->
                    ClientHandshake.performPqcClientHandshake(
                            baseUrl(server), PerformPqcClientHandshakeOptions.of("test-client")).join());
            assertInstanceOf(ClientHandshake.StlsHandshakeFailed.class, e.getCause());
            assertFalse(e.getCause().getMessage().isEmpty());
        } finally {
            server.stop(0);
        }
    }
}

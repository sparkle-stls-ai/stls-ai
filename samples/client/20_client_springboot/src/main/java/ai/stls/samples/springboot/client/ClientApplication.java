package ai.stls.samples.springboot.client;

import ai.stls.core.crypto.StlsDirection;
import ai.stls.core.crypto.StlsTransport;
import ai.stls.core.handshake.ClientHandshake;
import ai.stls.core.handshake.ClientHandshake.StlsClientSession;
import ai.stls.core.handshake.PerformClientHandshakeOptions;
import ai.stls.core.handshake.PerformPqcClientHandshakeOptions;
import ai.stls.core.providers.GetSessionProviderOptions;
import ai.stls.core.providers.KeySessionProvider;
import ai.stls.core.providers.KeySessionProviderFactory;
import ai.stls.core.providers.KeySessionProviderType;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.ConfigurableApplicationContext;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Map;
import java.util.concurrent.CompletableFuture;

/**
 * 20_client_springboot — client half of the Spring Boot STLS sample.
 * See README.md and samples/client/13_client_core/client.ts for the
 * full rationale (direction labeling, DIDComm-shaped messages). Unlike
 * the server, this is a one-shot command-line Spring Boot app (no
 * embedded web server): it performs one handshake, sends one ping, and
 * exits with RESULT: PASS/FAIL — same shape as every other sample
 * client, just wired through Spring's {@code ApplicationRunner}
 * instead of a bare {@code main()}.
 */
@SpringBootApplication
public class ClientApplication implements ApplicationRunner {

    private static final String BASE_URL = System.getenv().getOrDefault("BASE_URL", "http://localhost:8301");
    private static final String CLIENT_DID = "did:example:client-springboot";
    private static final String SERVER_DID = "did:example:server-springboot";
    private static final String PROVIDER_NAME =
            System.getenv().getOrDefault("KEY_PROVIDER_NAME", "base").trim().toLowerCase();

    private final ConfigurableApplicationContext context;
    private final ObjectMapper objectMapper;

    public ClientApplication(ConfigurableApplicationContext context, ObjectMapper objectMapper) {
        this.context = context;
        this.objectMapper = objectMapper;
    }

    public static void main(String[] args) {
        SpringApplication app = new SpringApplication(ClientApplication.class);
        app.setWebApplicationType(org.springframework.boot.WebApplicationType.NONE);
        app.setBannerMode(org.springframework.boot.Banner.Mode.OFF);
        app.run(args);
    }

    @Override
    public void run(ApplicationArguments args) throws Exception {
        int code = 1;
        try {
            runScenario();
            code = 0;
        } catch (Exception e) {
            System.out.println("RESULT: FAIL — " + e.getMessage());
            e.printStackTrace();
        }
        final int exitCode = code;
        SpringApplication.exit(context, () -> exitCode);
        System.exit(exitCode);
    }

    private void runScenario() throws Exception {
        System.out.printf(
                "=== 20_springboot core-only bidirectional ping/pong (Java/Spring Boot) — provider=%s ===%n",
                PROVIDER_NAME);

        StlsClientSession session = establishSession();
        System.out.printf("  session established: session_id=%s%n", session.sessionId());

        DidCommMessage ping = DidCommMessage.build(
                "https://stls.example/protocols/ping/1.0/ping",
                CLIENT_DID,
                SERVER_DID,
                Map.of("text", "hello from client-springboot (provider=" + PROVIDER_NAME + ")"));
        System.out.printf("  sending (c2s): %s%n", ping.body());

        Map<String, String> envelope = session.transport().encryptJson(ping);
        Map<String, String> pongEnvelope = postPing(session.sessionId(), envelope);

        DidCommMessage pong = objectMapper.convertValue(
                session.transport().decryptJson(pongEnvelope), DidCommMessage.class);
        System.out.printf("  received (s2c): %s%n", pong.body());

        String expectedText = String.valueOf(ping.body().get("text")).toUpperCase() + " — ACK FROM SERVER-SPRINGBOOT";
        if (!ping.id().equals(pong.thid())) {
            throw new AssertionError("thid mismatch: expected " + ping.id() + ", got " + pong.thid());
        }
        if (!expectedText.equals(pong.body().get("text"))) {
            throw new AssertionError("unexpected pong text: " + pong.body().get("text"));
        }

        System.out.println("RESULT: PASS");
    }

    private StlsClientSession establishSession() {
        if (PROVIDER_NAME.equals("pqc")) {
            return ClientHandshake.performPqcClientHandshake(
                    BASE_URL,
                    PerformPqcClientHandshakeOptions.of("client-springboot").withDirection(StlsDirection.C2S)
            ).join();
        }

        // base/arqit: resolve our own kid + session key first, and pass
        // the kid along as a hint so the server resolves the exact same
        // key instead of a plain "next available" lookup — see
        // HandshakeRequest.kid's own Javadoc.
        KeySessionProvider provider = KeySessionProviderFactory.getSessionProvider(
                GetSessionProviderOptions.of(KeySessionProviderType.CLIENT).withName(PROVIDER_NAME)
        ).join();

        String kid = provider.getSessionKeyIdentifier(null).join();
        byte[] sessionKey = provider.getSessionKeyData(kid).join();

        return ClientHandshake.performClientHandshake(
                BASE_URL,
                sessionKey,
                PerformClientHandshakeOptions.of("client-springboot").withKid(kid).withDirection(StlsDirection.C2S)
        ).join();
    }

    private Map<String, String> postPing(String sessionId, Map<String, String> envelope) throws Exception {
        HttpClient httpClient = HttpClient.newHttpClient();
        HttpRequest request = HttpRequest.newBuilder(URI.create(BASE_URL + "/ping"))
                .header("content-type", "application/json")
                .header(ai.stls.core.StlsCoreConstants.HEADER_SESSION_ID, sessionId)
                .POST(HttpRequest.BodyPublishers.ofString(objectMapper.writeValueAsString(envelope)))
                .build();

        CompletableFuture<HttpResponse<String>> future =
                httpClient.sendAsync(request, HttpResponse.BodyHandlers.ofString());
        HttpResponse<String> response = future.join();

        if (response.statusCode() != 200) {
            throw new IllegalStateException("server responded " + response.statusCode() + ": " + response.body());
        }

        return objectMapper.readValue(response.body(), new com.fasterxml.jackson.core.type.TypeReference<Map<String, String>>() {});
    }
}

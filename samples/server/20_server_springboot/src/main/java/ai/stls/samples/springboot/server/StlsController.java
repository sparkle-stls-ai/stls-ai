package ai.stls.samples.springboot.server;

import ai.stls.core.crypto.StlsDirection;
import ai.stls.core.crypto.StlsTransport;
import ai.stls.core.handshake.Handshake;
import ai.stls.core.handshake.HandshakeError;
import ai.stls.core.handshake.HandshakePqc;
import ai.stls.core.handshake.HandshakeRequest;
import ai.stls.core.handshake.HandshakeResponse;
import ai.stls.core.handshake.PqcHandshakeError;
import ai.stls.core.handshake.PqcHandshakeRequest;
import ai.stls.core.handshake.PqcHandshakeResponse;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletionException;

import static ai.stls.core.StlsCoreConstants.HEADER_SESSION_ID;

/**
 * Wire-level routes, real Spring Boot ({@code @RestController}) this
 * time — see samples/server/13_server_core/server.ts for the full
 * rationale (direction labeling, DIDComm-shaped messages, no
 * stls-a2a/stls-mcp); this is the same shape against java/stls-core:
 *
 * <pre>
 *   POST /stls/handshake      — base/arqit (Handshake.performHandshake)
 *   POST /stls/pqc/handshake  — pqc (HandshakePqc.performPqcHandshake)
 *   POST /ping                — the actual bidirectional exchange
 * </pre>
 */
@RestController
public final class StlsController {

    private static final String SERVER_DID = "did:example:server-springboot";
    private static final String CLIENT_DID = "did:example:client-springboot";

    private final StlsServerState context;
    private final ObjectMapper objectMapper;

    public StlsController(StlsServerState context, ObjectMapper objectMapper) {
        this.context = context;
        this.objectMapper = objectMapper;
    }

    @PostMapping("/stls/handshake")
    public ResponseEntity<?> handshake(@RequestBody HandshakeRequest request) {
        try {
            // direction=S2C: this node encrypts with the s2c key and
            // decrypts with the c2s key — the client (direction=C2S)
            // does the opposite. See StlsTransport's own Javadoc.
            HandshakeResponse response = Handshake.performHandshake(
                    request, context.keySessionProvider(), context.sessionCache(), StlsDirection.S2C).join();
            return ResponseEntity.ok(response);
        } catch (CompletionException e) {
            if (e.getCause() instanceof HandshakeError err) {
                return ResponseEntity.status(err.code() == -32600 ? 400 : 503)
                        .body(Map.of("error", err.getMessage(), "code", err.code()));
            }
            throw e;
        }
    }

    @PostMapping("/stls/pqc/handshake")
    public ResponseEntity<?> pqcHandshake(@RequestBody PqcHandshakeRequest request) {
        try {
            PqcHandshakeResponse response = HandshakePqc.performPqcHandshake(
                    request, context.sessionCache(), StlsDirection.S2C).join();
            return ResponseEntity.ok(response);
        } catch (CompletionException e) {
            if (e.getCause() instanceof PqcHandshakeError err) {
                return ResponseEntity.status(err.code() == -32600 ? 400 : 503)
                        .body(Map.of("error", err.getMessage(), "code", err.code()));
            }
            throw e;
        }
    }

    @PostMapping("/ping")
    public ResponseEntity<?> ping(
            @RequestHeader(HEADER_SESSION_ID) String sessionId,
            @RequestBody Map<String, String> envelopeDict) {

        Optional<StlsTransport> transport = context.sessionCache().get(sessionId).join();
        if (transport.isEmpty()) {
            return ResponseEntity.status(404).body(Map.of("error", "Unknown session_id"));
        }

        DidCommMessage ping;
        try {
            Object decrypted = transport.get().decryptJson(envelopeDict);
            ping = objectMapper.convertValue(decrypted, DidCommMessage.class);
        } catch (RuntimeException e) {
            return ResponseEntity.status(400).body(Map.of("error", "Decrypt failed: " + e.getMessage()));
        }

        String originalText = String.valueOf(ping.body().getOrDefault("text", ""));
        System.out.printf("[20_server_springboot] received (session=%s): %s%n", sessionId, ping.body());

        DidCommMessage pong = DidCommMessage.build(
                "https://stls.example/protocols/ping/1.0/pong",
                SERVER_DID,
                CLIENT_DID,
                Map.of("text", originalText.toUpperCase() + " — ACK FROM SERVER-SPRINGBOOT"),
                ping.id());

        // Encrypted on the OTHER direction: the server's encrypt() uses
        // its s2c key, which the client decrypts with its own s2c key —
        // the actual point of this sample.
        Map<String, String> pongEnvelope = transport.get().encryptJson(pong);
        return ResponseEntity.ok(pongEnvelope);
    }
}

package ai.stls.samples.springboot.server;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * DIDComm v2 plaintext message envelope shape
 * (id/type/from/to/created_time/body/thid) — format-compatibility
 * exploration only, not real DIDComm crypto (no JWE/JWS, no DID
 * resolution). {@code StlsTransport}'s AES-256-GCM+HMAC is the only
 * encryption layer. Same shape as samples/{client,server}/13_*_core's
 * DidCommMessage. Real DIDComm integration is out of scope for
 * stls-core (see the project's "DIDComm evolution" backlog note).
 */
public record DidCommMessage(
        @JsonProperty("id") String id,
        @JsonProperty("type") String type,
        @JsonProperty("from") String from,
        @JsonProperty("to") List<String> to,
        @JsonProperty("created_time") long createdTime,
        @JsonProperty("body") Map<String, Object> body,
        @JsonInclude(JsonInclude.Include.NON_NULL) @JsonProperty("thid") String thid) {

    public static DidCommMessage build(String type, String from, String to, Map<String, Object> body) {
        return build(type, from, to, body, null);
    }

    public static DidCommMessage build(String type, String from, String to, Map<String, Object> body, String thid) {
        return new DidCommMessage(
                UUID.randomUUID().toString(), type, from, List.of(to), Instant.now().getEpochSecond(), body, thid);
    }
}

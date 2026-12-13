package ai.stls.samples.springboot.client;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * DIDComm v2 plaintext message envelope shape — same format as the
 * server's own {@code DidCommMessage}; kept as a separate copy in this
 * project rather than a shared module, same as the Node samples'
 * client/server pair (each is launched and built independently).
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
        return new DidCommMessage(
                UUID.randomUUID().toString(), type, from, List.of(to), Instant.now().getEpochSecond(), body, null);
    }
}

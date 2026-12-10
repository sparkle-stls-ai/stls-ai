package ai.stls.core.auth;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Port of AuditEntry in python/stls-core and node/stls-core
 * (auth/models.ts).
 */
public final class AuditEntry {

    private final Instant timestamp;
    private final String keyId;
    private final String clientId;
    private final String endpoint;
    private final AuthResult result;
    private final String remoteAddr;
    private final String requestId;

    public AuditEntry(Instant timestamp, String keyId, String clientId, String endpoint, AuthResult result,
            String remoteAddr, String requestId) {
        this.timestamp = timestamp;
        this.keyId = keyId;
        this.clientId = clientId;
        this.endpoint = endpoint;
        this.result = result;
        this.remoteAddr = remoteAddr != null ? remoteAddr : "";
        this.requestId = requestId != null ? requestId : "";
    }

    public AuditEntry(Instant timestamp, String keyId, String clientId, String endpoint, AuthResult result) {
        this(timestamp, keyId, clientId, endpoint, result, "", "");
    }

    public Instant timestamp() {
        return timestamp;
    }

    public String keyId() {
        return keyId;
    }

    public String clientId() {
        return clientId;
    }

    public String endpoint() {
        return endpoint;
    }

    public AuthResult result() {
        return result;
    }

    public String remoteAddr() {
        return remoteAddr;
    }

    public String requestId() {
        return requestId;
    }

    public Map<String, Object> toDict() {
        Map<String, Object> dict = new LinkedHashMap<>();
        dict.put("timestamp", timestamp.toString());
        dict.put("key_id", keyId);
        dict.put("client_id", clientId);
        dict.put("endpoint", endpoint);
        dict.put("result", result.name().toLowerCase());
        dict.put("remote_addr", remoteAddr);
        dict.put("request_id", requestId);
        return dict;
    }
}

package ai.stls.core.auth;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * {@code keyId} always holds the SHA-256 hex digest of the raw key value
 * — the plaintext is never persisted or logged. Port of KeyRecord in
 * python/stls-core and node/stls-core (auth/models.ts).
 *
 * Immutable; build with {@link #of(String, String)} and the {@code with*}
 * copy methods. {@link #toDict}/{@link #fromDict} use a plain
 * {@code Map<String, Object>} (not Jackson directly) so any JSON library
 * the caller already has (here: Jackson, via {@code ObjectMapper}'s
 * generic {@code Map} (de)serialization) can carry it — same role as
 * Python's dict / the TS {@code Record<string, unknown>}.
 */
public final class KeyRecord {

    private final String keyId;
    private final String clientId;
    private final List<String> scopes;
    private final List<String> endpoints;
    private final Instant expiresAt;
    private final Instant createdAt;
    private final String description;
    private final Map<String, Object> metadata;

    private KeyRecord(String keyId, String clientId, List<String> scopes, List<String> endpoints,
            Instant expiresAt, Instant createdAt, String description, Map<String, Object> metadata) {
        this.keyId = keyId;
        this.clientId = clientId;
        this.scopes = scopes;
        this.endpoints = endpoints;
        this.expiresAt = expiresAt;
        this.createdAt = createdAt;
        this.description = description;
        this.metadata = metadata;
    }

    public static KeyRecord of(String keyId, String clientId) {
        return new KeyRecord(keyId, clientId, List.of(), List.of(), null, Instant.now(), "", Map.of());
    }

    public KeyRecord withScopes(List<String> scopes) {
        return new KeyRecord(keyId, clientId, List.copyOf(scopes), endpoints, expiresAt, createdAt, description, metadata);
    }

    public KeyRecord withEndpoints(List<String> endpoints) {
        return new KeyRecord(keyId, clientId, scopes, List.copyOf(endpoints), expiresAt, createdAt, description, metadata);
    }

    public KeyRecord withExpiresAt(Instant expiresAt) {
        return new KeyRecord(keyId, clientId, scopes, endpoints, expiresAt, createdAt, description, metadata);
    }

    public KeyRecord withCreatedAt(Instant createdAt) {
        return new KeyRecord(keyId, clientId, scopes, endpoints, expiresAt, createdAt, description, metadata);
    }

    public KeyRecord withDescription(String description) {
        return new KeyRecord(keyId, clientId, scopes, endpoints, expiresAt, createdAt, description, metadata);
    }

    public KeyRecord withMetadata(Map<String, Object> metadata) {
        return new KeyRecord(keyId, clientId, scopes, endpoints, expiresAt, createdAt, description, Map.copyOf(metadata));
    }

    public String keyId() {
        return keyId;
    }

    public String clientId() {
        return clientId;
    }

    public List<String> scopes() {
        return scopes;
    }

    public List<String> endpoints() {
        return endpoints;
    }

    public Instant expiresAt() {
        return expiresAt;
    }

    public Instant createdAt() {
        return createdAt;
    }

    public String description() {
        return description;
    }

    public Map<String, Object> metadata() {
        return metadata;
    }

    public boolean isExpired() {
        return expiresAt != null && !Instant.now().isBefore(expiresAt);
    }

    /**
     * True if this key is authorized for the requested endpoint.
     * Prefix-based: endpoints=["/secure-a2a"] also authorizes "/secure-a2a/stream".
     * An empty list means wildcard.
     */
    public boolean allowsEndpoint(String endpoint) {
        if (endpoints.isEmpty()) {
            return true;
        }
        String norm = stripTrailingSlashes(endpoint);
        for (String e : endpoints) {
            String ne = stripTrailingSlashes(e);
            if (norm.equals(ne) || norm.startsWith(ne + "/")) {
                return true;
            }
        }
        return false;
    }

    public boolean hasScope(String scope) {
        return scopes.contains("*") || scopes.contains(scope);
    }

    public Map<String, Object> toDict() {
        Map<String, Object> dict = new LinkedHashMap<>();
        dict.put("key_id", keyId);
        dict.put("client_id", clientId);
        dict.put("scopes", scopes);
        dict.put("endpoints", endpoints);
        dict.put("expires_at", expiresAt != null ? expiresAt.toString() : null);
        dict.put("created_at", createdAt.toString());
        dict.put("description", description);
        dict.put("metadata", metadata);
        return dict;
    }

    @SuppressWarnings("unchecked")
    public static KeyRecord fromDict(Map<String, Object> data) {
        String expiresAtRaw = (String) data.get("expires_at");
        String createdAtRaw = (String) data.get("created_at");
        List<String> scopes = (List<String>) data.getOrDefault("scopes", List.of());
        List<String> endpoints = (List<String>) data.getOrDefault("endpoints", List.of());
        Map<String, Object> metadata = (Map<String, Object>) data.getOrDefault("metadata", Map.of());

        return new KeyRecord(
                (String) data.get("key_id"),
                (String) data.get("client_id"),
                List.copyOf(scopes),
                List.copyOf(endpoints),
                (expiresAtRaw != null && !expiresAtRaw.isEmpty()) ? parseInstant(expiresAtRaw) : null,
                (createdAtRaw != null && !createdAtRaw.isEmpty()) ? parseInstant(createdAtRaw) : Instant.now(),
                (String) data.getOrDefault("description", ""),
                Map.copyOf(metadata));
    }

    /**
     * Parses an ISO-8601 timestamp as produced by this class ({@code "Z"}
     * suffix, via {@link Instant#toString()}), by Python's
     * {@code datetime.isoformat()} (a {@code "+00:00"} offset, not
     * {@code "Z"}) or by JS {@code Date.toISOString()} ({@code "Z"},
     * millisecond precision). {@link Instant#parse} alone only accepts
     * the first and third; {@link OffsetDateTime#parse} accepts all
     * three.
     */
    private static Instant parseInstant(String raw) {
        return OffsetDateTime.parse(raw).toInstant();
    }

    // Linear trailing-slash trim (mirrors Python's str.rstrip("/") / node's
    // own hand-rolled loop). An unanchored regex like /\/+$/ would retry
    // its greedy match at every position on backtracking, which is
    // quadratic in the input length on attacker-controlled input such as
    // a long run of slashes (CodeQL: polynomial ReDoS) — avoided here by
    // construction, since this isn't regex-based at all.
    private static String stripTrailingSlashes(String value) {
        int end = value.length();
        while (end > 0 && value.charAt(end - 1) == '/') {
            end--;
        }
        return value.substring(0, end);
    }
}

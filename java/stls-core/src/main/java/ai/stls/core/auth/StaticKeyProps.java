package ai.stls.core.auth;

import java.util.List;
import java.util.Map;

/**
 * Options for {@link StaticLoader#fromPlaintext}. Port of the TS
 * {@code StaticKeyProps} interface (auth/loaders.ts).
 */
public record StaticKeyProps(
        String clientId,
        List<String> scopes,
        List<String> endpoints,
        String description,
        Map<String, Object> metadata) {

    public static StaticKeyProps of() {
        return new StaticKeyProps(null, List.of(), List.of(), "", Map.of());
    }

    public StaticKeyProps withClientId(String clientId) {
        return new StaticKeyProps(clientId, scopes, endpoints, description, metadata);
    }

    public StaticKeyProps withScopes(List<String> scopes) {
        return new StaticKeyProps(clientId, List.copyOf(scopes), endpoints, description, metadata);
    }

    public StaticKeyProps withEndpoints(List<String> endpoints) {
        return new StaticKeyProps(clientId, scopes, List.copyOf(endpoints), description, metadata);
    }

    public StaticKeyProps withDescription(String description) {
        return new StaticKeyProps(clientId, scopes, endpoints, description, metadata);
    }

    public StaticKeyProps withMetadata(Map<String, Object> metadata) {
        return new StaticKeyProps(clientId, scopes, endpoints, description, Map.copyOf(metadata));
    }
}

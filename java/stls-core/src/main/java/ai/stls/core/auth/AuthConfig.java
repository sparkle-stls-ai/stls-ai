package ai.stls.core.auth;

import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Static authorization configuration, with no loader/Redis/refresh.
 * Does not replace {@link ApiKeyManager}: where key rotation without
 * restarts, structured audit, or per-key scope/endpoint checks are
 * needed, use {@link ApiKeyManager} instead.
 *
 * Port of AuthConfig in python/stls-core and node/stls-core
 * (auth/models.ts).
 */
public final class AuthConfig {

    private final Set<String> bearerTokens;
    private final Set<String> apiKeys;
    private final String realm;

    public AuthConfig(Set<String> bearerTokens, Set<String> apiKeys, String realm) {
        this.bearerTokens = bearerTokens != null ? new LinkedHashSet<>(bearerTokens) : new LinkedHashSet<>();
        this.apiKeys = apiKeys != null ? new LinkedHashSet<>(apiKeys) : new LinkedHashSet<>();
        this.realm = realm != null ? realm : "STLS";
    }

    public AuthConfig() {
        this(Set.of(), Set.of(), "STLS");
    }

    public Set<String> bearerTokens() {
        return bearerTokens;
    }

    public Set<String> apiKeys() {
        return apiKeys;
    }

    public String realm() {
        return realm;
    }

    public boolean enabled() {
        return !bearerTokens.isEmpty() || !apiKeys.isEmpty();
    }

    /** Verifies the supplied credentials. True if at least one scheme is valid. */
    public boolean check(String authorization, String apiKey) {
        if (!bearerTokens.isEmpty() && authorization != null && !authorization.isEmpty()) {
            String[] parts = authorization.split(" ", 2);
            if (parts.length >= 2 && parts[0].equalsIgnoreCase("bearer")) {
                String token = parts[1];
                for (String candidate : bearerTokens) {
                    if (ApiKeyCrypto.constantTimeEqual(token, candidate)) {
                        return true;
                    }
                }
            }
        }

        if (!apiKeys.isEmpty() && apiKey != null && !apiKey.isEmpty()) {
            for (String candidate : apiKeys) {
                if (ApiKeyCrypto.constantTimeEqual(apiKey, candidate)) {
                    return true;
                }
            }
        }

        return false;
    }
}

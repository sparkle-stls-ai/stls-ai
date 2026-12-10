package ai.stls.core.auth;

/** Port of AuthResult in python/stls-core and node/stls-core (auth/models.ts). */
public enum AuthResult {
    OK,
    INVALID,
    REVOKED,
    EXPIRED,
    SCOPE_DENIED,
    INTERNAL_ERROR
}

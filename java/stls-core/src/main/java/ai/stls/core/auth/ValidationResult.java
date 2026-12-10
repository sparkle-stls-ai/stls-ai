package ai.stls.core.auth;

/**
 * Port of ValidationResult in python/stls-core and node/stls-core
 * (auth/models.ts).
 */
public record ValidationResult(AuthResult result, KeyRecord record, AuditEntry audit) {

    public boolean ok() {
        return result == AuthResult.OK;
    }

    /** Value for the WWW-Authenticate header on 401 responses (RFC 7235). */
    public String wwwAuthenticateHeader(String realm) {
        if (result == AuthResult.EXPIRED) {
            return "ApiKey realm=\"" + realm + "\", error=\"token_expired\"";
        }
        if (result == AuthResult.REVOKED) {
            return "ApiKey realm=\"" + realm + "\", error=\"token_revoked\"";
        }
        if (result == AuthResult.SCOPE_DENIED) {
            return "ApiKey realm=\"" + realm + "\", error=\"insufficient_scope\"";
        }
        return "ApiKey realm=\"" + realm + "\"";
    }

    public String wwwAuthenticateHeader() {
        return wwwAuthenticateHeader("STLS");
    }
}

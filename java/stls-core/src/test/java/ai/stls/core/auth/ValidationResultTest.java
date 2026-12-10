package ai.stls.core.auth;

import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Java mirror of the A10-A11 ValidationResult cases in python/stls-core's
 * test_stls_core_auth.py.
 */
class ValidationResultTest {

    private AuditEntry audit(AuthResult result) {
        return new AuditEntry(Instant.now(), "test-kid", "test-client", "/secure-a2a", result);
    }

    @Test
    void okIsTrueOnlyForOk() {
        KeyRecord record = KeyRecord.of("kid", "cid");
        ValidationResult ok = new ValidationResult(AuthResult.OK, record, audit(AuthResult.OK));
        assertTrue(ok.ok());

        for (AuthResult result : new AuthResult[]{AuthResult.INVALID, AuthResult.EXPIRED,
                AuthResult.REVOKED, AuthResult.SCOPE_DENIED}) {
            ValidationResult vr = new ValidationResult(result, null, audit(result));
            assertFalse(vr.ok());
        }
    }

    @Test
    void wwwAuthenticateHeaderPerResult() {
        assertTrue(new ValidationResult(AuthResult.EXPIRED, null, audit(AuthResult.EXPIRED))
                .wwwAuthenticateHeader().contains("token_expired"));
        assertTrue(new ValidationResult(AuthResult.REVOKED, null, audit(AuthResult.REVOKED))
                .wwwAuthenticateHeader().contains("token_revoked"));
        assertTrue(new ValidationResult(AuthResult.SCOPE_DENIED, null, audit(AuthResult.SCOPE_DENIED))
                .wwwAuthenticateHeader().contains("insufficient_scope"));
        assertTrue(new ValidationResult(AuthResult.INVALID, null, audit(AuthResult.INVALID))
                .wwwAuthenticateHeader().contains("ApiKey"));
    }
}

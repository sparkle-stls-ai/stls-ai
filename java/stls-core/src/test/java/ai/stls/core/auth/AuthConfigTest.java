package ai.stls.core.auth;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Java mirror of the A15-A29 AuthConfig cases in python/stls-core's
 * test_stls_core_auth.py.
 */
class AuthConfigTest {

    @Test
    void emptyConfigIsDisabled() {
        assertFalse(new AuthConfig().enabled());
    }

    @Test
    void apiKeysConfiguredEnablesIt() {
        assertTrue(new AuthConfig(Set.of(), Set.of("key-1"), null).enabled());
    }

    @Test
    void bearerTokensConfiguredEnablesIt() {
        assertTrue(new AuthConfig(Set.of("tok-1"), Set.of(), null).enabled());
    }

    @Test
    void checkApiKeyCorrect() {
        AuthConfig cfg = new AuthConfig(Set.of(), Set.of("secret-key-1"), null);
        assertTrue(cfg.check(null, "secret-key-1"));
    }

    @Test
    void checkApiKeyWrong() {
        AuthConfig cfg = new AuthConfig(Set.of(), Set.of("secret-key-1"), null);
        assertFalse(cfg.check(null, "wrong-key"));
    }

    @Test
    void checkBearerCorrect() {
        AuthConfig cfg = new AuthConfig(Set.of("tok-abc"), Set.of(), null);
        assertTrue(cfg.check("Bearer tok-abc", null));
    }

    @Test
    void checkBearerWrongScheme() {
        AuthConfig cfg = new AuthConfig(Set.of("tok-abc"), Set.of(), null);
        assertFalse(cfg.check("Basic tok-abc", null));
    }

    @Test
    void checkBearerMalformedNoSpace() {
        AuthConfig cfg = new AuthConfig(Set.of("tok-abc"), Set.of(), null);
        assertFalse(cfg.check("tok-abc", null));
    }

    @ParameterizedTest
    @ValueSource(strings = {"Bearer", "bearer", "BEARER", "BeArEr"})
    void checkBearerSchemeCaseInsensitive(String scheme) {
        AuthConfig cfg = new AuthConfig(Set.of("tok-abc"), Set.of(), null);
        assertTrue(cfg.check(scheme + " tok-abc", null));
    }

    @Test
    void checkNoCredentials() {
        AuthConfig cfg = new AuthConfig(Set.of("t"), Set.of("k"), null);
        assertFalse(cfg.check(null, null));
    }

    @Test
    void checkBearerIgnoredIfNotConfigured() {
        AuthConfig cfg = new AuthConfig(Set.of(), Set.of("k"), null);
        assertFalse(cfg.check("Bearer qualunque-token", null));
    }

    @Test
    void checkApiKeyIgnoredIfNotConfigured() {
        AuthConfig cfg = new AuthConfig(Set.of("t"), Set.of(), null);
        assertFalse(cfg.check(null, "qualunque-chiave"));
    }

    @Test
    void checkBothSchemesEitherSuffices() {
        AuthConfig cfg = new AuthConfig(Set.of("tok-1"), Set.of("key-1"), null);
        assertTrue(cfg.check(null, "key-1"));
        assertTrue(cfg.check("Bearer tok-1", null));
        assertTrue(cfg.check("Bearer tok-1", "key-1"));
        assertFalse(cfg.check("Bearer wrong", "wrong"));
    }

    @Test
    void checkMatchesAnyKeyInSet() {
        AuthConfig cfg = new AuthConfig(Set.of(), Set.of("key-1", "key-2", "key-3"), null);
        assertTrue(cfg.check(null, "key-1"));
        assertTrue(cfg.check(null, "key-2"));
        assertTrue(cfg.check(null, "key-3"));
        assertFalse(cfg.check(null, "key-4"));
    }

    @Test
    void realmDefault() {
        assertTrue(new AuthConfig().realm().equals("STLS"));
    }

    @Test
    void realmCustom() {
        AuthConfig cfg = new AuthConfig(Set.of(), Set.of(), "My Server");
        assertTrue(cfg.realm().equals("My Server"));
    }
}

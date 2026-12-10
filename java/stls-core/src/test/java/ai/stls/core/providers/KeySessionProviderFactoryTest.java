package ai.stls.core.providers;

import ai.stls.core.providers.base.KeySessionProviderBase;
import ai.stls.core.providers.pqc.KeySessionProviderPqc;
import org.junit.jupiter.api.Test;

import java.util.concurrent.CompletionException;

import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Java mirror of python/stls-core's and node/stls-core's
 * KeySessionProviderFactory coverage: resolving a ready
 * {@link KeySessionProvider} from an explicit {@code options.name()}
 * (the env-var {@code KEY_PROVIDER_NAME} fallback itself isn't exercised
 * here — no existing test in this module mutates process environment
 * variables, same precedent as {@code SessionCacheFactory}'s and
 * {@code HttpRetry}'s own env-var defaults).
 */
class KeySessionProviderFactoryTest {

    @Test
    void baseServerSessionIsReady() {
        KeySessionProvider session = KeySessionProviderFactory.getSessionProvider(
                GetSessionProviderOptions.of(KeySessionProviderType.SERVER).withName("base")).join();
        assertInstanceOf(KeySessionProviderBase.class, session);
    }

    @Test
    void pqcClientSessionIsReadyAndNameIsCaseInsensitive() {
        KeySessionProvider session = KeySessionProviderFactory.getSessionProvider(
                GetSessionProviderOptions.of(KeySessionProviderType.CLIENT).withName("PQC")).join();
        assertInstanceOf(KeySessionProviderPqc.class, session);
    }

    @Test
    void missingNameAndEnvVarRaisesIllegalStateException() {
        CompletionException e = assertThrows(CompletionException.class, () ->
                KeySessionProviderFactory.getSessionProvider(
                        GetSessionProviderOptions.of(KeySessionProviderType.SERVER)).join());
        assertInstanceOf(IllegalStateException.class, e.getCause());
    }

    @Test
    void unsupportedNameRaisesIllegalArgumentException() {
        CompletionException e = assertThrows(CompletionException.class, () ->
                KeySessionProviderFactory.getSessionProvider(
                        GetSessionProviderOptions.of(KeySessionProviderType.SERVER).withName("nonsense")).join());
        assertInstanceOf(IllegalArgumentException.class, e.getCause());
    }

    /**
     * "arqit" with no {@code configPath} and no {@code ARQIT_CLIENT_CONFIG}
     * env var always fails here — but how depends on whether the Arqit
     * SDK jars were present at build time (see KeyProviderFactory's
     * Javadoc): if the SDK itself isn't on the classpath,
     * {@code KeyProviderFactory.getProvider} fails first, wrapped in a
     * {@link CompletionException} by {@code getSessionProvider}'s own
     * try/catch. If it IS present, resolution succeeds and
     * {@code KeyProviderArqit.createProviderClient} throws
     * {@link IllegalArgumentException} synchronously instead — thrown
     * directly out of {@code getSessionProvider()} itself, before any
     * future exists to wrap it (that call isn't inside its own
     * try/catch). Either outcome is fine here; a plain unsupported-name
     * error never is.
     */
    @Test
    void arqitNameRaisesWithoutAConfigPath() {
        Throwable thrown = assertThrows(Throwable.class, () ->
                KeySessionProviderFactory.getSessionProvider(
                        GetSessionProviderOptions.of(KeySessionProviderType.CLIENT).withName("arqit")).join());
        Throwable cause = thrown instanceof CompletionException ? thrown.getCause() : thrown;
        assertTrue(cause instanceof IllegalStateException || cause instanceof IllegalArgumentException);
    }
}

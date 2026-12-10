package ai.stls.core.providers;

import ai.stls.core.providers.base.KeySessionProviderBase;
import ai.stls.core.providers.pqc.KeySessionProviderPqc;
import org.junit.jupiter.api.Test;

import java.util.concurrent.CompletionException;

import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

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

    @Test
    void arqitNameRaisesIllegalStateException() {
        CompletionException e = assertThrows(CompletionException.class, () ->
                KeySessionProviderFactory.getSessionProvider(
                        GetSessionProviderOptions.of(KeySessionProviderType.CLIENT).withName("arqit")).join());
        assertInstanceOf(IllegalStateException.class, e.getCause());
    }
}

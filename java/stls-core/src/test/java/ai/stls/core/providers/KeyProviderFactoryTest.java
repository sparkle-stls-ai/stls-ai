package ai.stls.core.providers;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Java mirror of python/stls-core's and node/stls-core's
 * KeyProviderFactory coverage: name dispatch for "base"/"pqc" and a
 * generic unsupported-name error for anything else. "arqit" isn't
 * covered here — it's resolved reflectively against
 * ai.stls.core.providers.arqit.KeyProviderArqit (see KeyProviderFactory's
 * Javadoc), present only when the proprietary Arqit SDK jars were on
 * the classpath at build time, so this plain unit test can't assume
 * either outcome.
 */
class KeyProviderFactoryTest {

    @Test
    void baseResolvesToBaseProvider() {
        assertEquals("base", KeyProviderFactory.getProvider("base").getName());
    }

    @Test
    void pqcResolvesToPqcProvider() {
        assertEquals("pqc", KeyProviderFactory.getProvider("pqc").getName());
    }

    @Test
    void nameIsCaseInsensitiveAndTrimmed() {
        assertEquals("base", KeyProviderFactory.getProvider("  BASE  ").getName());
        assertEquals("pqc", KeyProviderFactory.getProvider("Pqc").getName());
    }

    @Test
    void unsupportedNameRaisesIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class, () -> KeyProviderFactory.getProvider("nonsense"));
    }

    /**
     * "arqit" is a recognized name either way: it resolves to a working
     * provider when the Arqit SDK jars were present at build time, or
     * fails with a clear IllegalStateException (never
     * IllegalArgumentException) when they weren't — never the generic
     * unsupported-name error this class gives for truly unknown names.
     */
    @Test
    void arqitIsRecognizedRegardlessOfSdkPresence() {
        try {
            assertEquals("arqit", KeyProviderFactory.getProvider("arqit").getName());
        } catch (IllegalStateException e) {
            assertEquals(true, e.getMessage().contains("arqit"));
        }
    }
}

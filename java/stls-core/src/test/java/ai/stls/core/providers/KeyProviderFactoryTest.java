package ai.stls.core.providers;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Java mirror of python/stls-core's and node/stls-core's
 * KeyProviderFactory coverage: name dispatch for "base"/"pqc", a
 * recognized-but-not-implemented-yet error for "arqit", and a generic
 * unsupported-name error for anything else.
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
    void arqitIsRecognizedButNotImplementedYet() {
        IllegalStateException e = assertThrows(IllegalStateException.class,
                () -> KeyProviderFactory.getProvider("arqit"));
        assertTrue(e.getMessage().contains("not implemented yet"));
    }

    @Test
    void unsupportedNameRaisesIllegalArgumentException() {
        assertThrows(IllegalArgumentException.class, () -> KeyProviderFactory.getProvider("nonsense"));
    }
}

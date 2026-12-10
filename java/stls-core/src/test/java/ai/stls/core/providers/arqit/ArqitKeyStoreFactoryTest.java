package ai.stls.core.providers.arqit;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertInstanceOf;

/**
 * Unit tests for {@link ArqitKeyStoreFactory}. Only the
 * {@code KEY_STORE_BACKEND} unset/"memory" paths are exercised here:
 * standard Java has no supported way to mutate {@code System.getenv()}
 * for the current process, so the {@code redis} and
 * unrecognized-value branches aren't reachable from a plain JUnit test
 * in this process. The {@code redis} branch's actual behavior is
 * covered end-to-end anyway, just not through the factory, by
 * {@link RedisArqitKeyStoreTest} constructing {@link RedisArqitKeyStore}
 * directly with the same constructor the factory would call.
 */
class ArqitKeyStoreFactoryTest {

    @Test
    void defaultBackendIsInMemory() {
        // No KEY_STORE_BACKEND set in this process's environment.
        assertInstanceOf(InMemoryArqitKeyStore.class, ArqitKeyStoreFactory.build("server"));
    }

    @Test
    void buildOwnerLockStoreDefaultsToInMemoryToo() {
        assertInstanceOf(InMemoryArqitKeyStore.class, ArqitKeyStoreFactory.buildOwnerLockStore());
    }
}

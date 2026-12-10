package ai.stls.core.auth;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for {@link ApiKeyManagerGroup}. Uses only disabled-cache
 * {@link ApiKeyManager}s (no Redis needed) since this class's own logic
 * (add/get/size/has, aggregated health) doesn't depend on a real cache.
 */
class ApiKeyManagerGroupTest {

    private ApiKeyManager disabledCacheManager() {
        return ApiKeyManager.fromLoader(new StaticLoader(),
                ApiKeyManagerOptions.of().withEnableCache(false).withAuditHook(null));
    }

    @Test
    void addIgnoresNullManager() {
        ApiKeyManagerGroup group = new ApiKeyManagerGroup();
        group.add("missing", null);
        assertEquals(0, group.size());
        assertFalse(group.has("missing"));
        assertNull(group.get("missing"));
    }

    @Test
    void addGetSizeHas() {
        ApiKeyManagerGroup group = new ApiKeyManagerGroup();
        ApiKeyManager manager = disabledCacheManager();
        group.add("a2a", manager);

        assertEquals(1, group.size());
        assertTrue(group.has("a2a"));
        assertEquals(manager, group.get("a2a"));
    }

    @Test
    void startAndStopAllManagers() {
        ApiKeyManagerGroup group = new ApiKeyManagerGroup();
        group.add("one", disabledCacheManager());
        group.add("two", disabledCacheManager());

        group.start().join();
        group.stop().join();
        // No exception thrown and both managers went through their lifecycle: success.
    }

    @Test
    void healthAggregatesAllManagersAsOkWhenEachIsOk() {
        ApiKeyManagerGroup group = new ApiKeyManagerGroup();
        group.add("one", disabledCacheManager());
        group.add("two", disabledCacheManager());
        group.start().join();

        try {
            Map<String, Object> health = group.health().join();
            assertEquals("ok", health.get("status"));
            assertTrue(health.containsKey("one"));
            assertTrue(health.containsKey("two"));
        } finally {
            group.stop().join();
        }
    }

    @Test
    void emptyGroupHealthIsOk() {
        ApiKeyManagerGroup group = new ApiKeyManagerGroup();
        Map<String, Object> health = group.health().join();
        assertEquals("ok", health.get("status"));
    }
}

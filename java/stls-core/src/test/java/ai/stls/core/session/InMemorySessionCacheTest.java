package ai.stls.core.session;

import org.junit.jupiter.api.Test;

import java.security.SecureRandom;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Java mirror of the M13-M17 cases in node/stls-core/tests/session.smoke.ts
 * and python/stls-core/tests/test_stls_core_session_cache.py — the
 * SESSION_KEY_MAX_AGE_SECONDS absolute key-rotation check (issue #6).
 * R-prefixed Redis cases live in {@link RedisSessionCacheTest} instead.
 */
class InMemorySessionCacheTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String SID1 = "session-1111-aaaa";
    private static final String KID1 = "kid-aaa-111";
    private static final String KID2 = "kid-bbb-222";

    private static byte[] freshKey() {
        byte[] key = new byte[32];
        RANDOM.nextBytes(key);
        return key;
    }

    private static void sleep(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new RuntimeException(e);
        }
    }

    @Test
    void m13_maxAgeDisabledByDefault() {
        InMemorySessionCache cache = new InMemorySessionCache(10, 60, 0);
        cache.put(SID1, KID1, freshKey(), null).join();
        assertTrue(cache.get(SID1).join().isPresent());
    }

    @Test
    void m14_maxAgeExpiry() {
        InMemorySessionCache cache = new InMemorySessionCache(10, 60, 1);
        cache.put(SID1, KID1, freshKey(), null).join();
        assertTrue(cache.get(SID1).join().isPresent());
        sleep(1100);
        assertFalse(cache.get(SID1).join().isPresent());
    }

    @Test
    void m15_maxAgeNotResetByUpdatePut() {
        InMemorySessionCache cache = new InMemorySessionCache(10, 60, 1);
        cache.put(SID1, KID1, freshKey(), null).join();
        sleep(600);
        cache.put(SID1, KID2, freshKey(), null).join(); // idempotent "update", same sessionId
        sleep(600);
        // ~1.2s since the original creation, > maxAgeSeconds=1
        assertFalse(cache.get(SID1).join().isPresent());
    }

    @Test
    void m16_maxAgeNotResetByAccess() {
        InMemorySessionCache cache = new InMemorySessionCache(10, 60, 1);
        cache.put(SID1, KID1, freshKey(), null).join();
        for (int i = 0; i < 3; i++) {
            sleep(400);
            cache.get(SID1).join(); // repeated access, mirroring the idle-TTL sliding test
        }
        assertFalse(cache.get(SID1).join().isPresent());
    }

    @Test
    void m17_hasAgreesWithGetAfterMaxAgeExpiry() {
        // M17 — has() must agree with get() after max-age expiry, even
        // as the FIRST call to see it (external review finding,
        // 2026-12): before this fix, has() only checked map
        // membership, never TTL/max-age.
        InMemorySessionCache cache = new InMemorySessionCache(10, 60, 1);
        cache.put(SID1, KID1, freshKey(), null).join();
        sleep(1100);
        assertFalse(cache.has(SID1).join());
        assertFalse(cache.get(SID1).join().isPresent()); // get() must agree
    }
}

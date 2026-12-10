package ai.stls.core.auth;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;

import java.io.IOException;
import java.net.ServerSocket;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Java mirror of node/stls-core's tests/auth.smoke.ts, scenario 1 and 2
 * (ApiKeyManager.fromStatic / fromLoader end-to-end against a real
 * Redis). Self-spawns a disposable {@code redis-server}, same pattern
 * as {@link RedisKeyCacheTest}.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class ApiKeyManagerTest {

    private Process redisProcess;
    private int redisPort;
    private String redisUrl;

    private static int findFreePort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }

    private static boolean redisServerBinaryAvailable() {
        for (String dir : System.getenv().getOrDefault("PATH", "").split(java.io.File.pathSeparator)) {
            if (new java.io.File(dir, "redis-server").canExecute()) {
                return true;
            }
        }
        return false;
    }

    @BeforeAll
    void startRedis() throws IOException, InterruptedException {
        Assumptions.assumeTrue(redisServerBinaryAvailable(), "redis-server not found on PATH — skipping ApiKeyManagerTest");
        redisPort = findFreePort();
        redisUrl = "redis://localhost:" + redisPort;
        redisProcess = new ProcessBuilder(
                "redis-server", "--port", String.valueOf(redisPort),
                "--save", "", "--appendonly", "no", "--daemonize", "no")
                .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .redirectError(ProcessBuilder.Redirect.DISCARD)
                .start();

        for (int attempt = 0; attempt < 50; attempt++) {
            try (RedisKeyCache probe = new RedisKeyCache(RedisKeyCacheOptions.of().withUrl(redisUrl).withNamespace("probe-" + UUID.randomUUID()))) {
                probe.ping().join();
                return;
            } catch (RuntimeException e) {
                Thread.sleep(100);
            }
        }
        throw new IllegalStateException("redis-server did not become ready on port " + redisPort + " in time");
    }

    @AfterAll
    void stopRedis() {
        if (redisProcess != null) {
            redisProcess.destroy();
        }
    }

    private ApiKeyManagerOptions options() {
        return ApiKeyManagerOptions.of()
                .withRedisUrl(redisUrl)
                .withNamespace("t-" + UUID.randomUUID())
                .withAuditHook(null); // keep test logs quiet
    }

    @Test
    void okInvalidScopeDeniedAndRevokedScenarios() {
        ApiKeyManager manager = ApiKeyManager.fromStatic(
                Map.of("good-key", StaticKeyProps.of().withClientId("agent-weather")
                        .withScopes(List.of("secure-a2a")).withEndpoints(List.of("/secure-a2a"))),
                true, options());

        try {
            manager.start().join();

            ValidationResult ok = manager.validate("good-key", "/secure-a2a").join();
            assertEquals(AuthResult.OK, ok.result());
            assertEquals("agent-weather", ok.record().clientId());

            ValidationResult invalid = manager.validate("wrong-key", "/secure-a2a").join();
            assertEquals(AuthResult.INVALID, invalid.result());

            ValidationResult scopeDenied = manager.validate("good-key", "/admin").join();
            assertEquals(AuthResult.SCOPE_DENIED, scopeDenied.result());

            manager.revoke(ApiKeyCrypto.hashKey("good-key")).join();
            ValidationResult revoked = manager.validate("good-key", "/secure-a2a").join();
            assertEquals(AuthResult.REVOKED, revoked.result());

            Map<String, Object> health = manager.health().join();
            assertEquals("ok", health.get("redis"));
        } finally {
            manager.stop().join();
        }
    }

    @Test
    void expiredKeyFromLoader() {
        KeyRecord expired = KeyRecord.of(ApiKeyCrypto.hashKey("expired-key"), "agent-old")
                .withExpiresAt(Instant.now().minusSeconds(1));
        StaticLoader loader = new StaticLoader(List.of(expired));
        ApiKeyManager manager = ApiKeyManager.fromLoader(loader, options().withEnableCache(true));

        try {
            manager.start().join();
            ValidationResult result = manager.validate("expired-key", "/secure-a2a").join();
            assertEquals(AuthResult.EXPIRED, result.result());
        } finally {
            manager.stop().join();
        }
    }

    @Test
    void addKeyMakesItImmediatelyValid() {
        ApiKeyManager manager = ApiKeyManager.fromLoader(new StaticLoader(), options());
        try {
            manager.start().join();
            KeyRecord record = KeyRecord.of(ApiKeyCrypto.hashKey("brand-new-key"), "agent-new")
                    .withScopes(List.of("secure-a2a"));
            manager.addKey(record).join();

            ValidationResult result = manager.validate("brand-new-key", "/anything").join();
            assertEquals(AuthResult.OK, result.result());
        } finally {
            manager.stop().join();
        }
    }

    @Test
    void validateRequestExtractsKeyFromHeaderOrQueryParam() {
        ApiKeyManager manager = ApiKeyManager.fromStatic(
                Map.of("header-key", StaticKeyProps.of().withClientId("agent-header")), true, options());
        try {
            manager.start().join();

            RequestLike withHeader = new RequestLike() {
                public String header(String name) {
                    return "x-api-key".equalsIgnoreCase(name) ? "header-key" : null;
                }

                public String queryParam(String name) {
                    return null;
                }

                public String path() {
                    return "/secure-a2a";
                }
            };
            assertEquals(AuthResult.OK, manager.validateRequest(withHeader).join().result());

            RequestLike noKey = new RequestLike() {
                public String header(String name) {
                    return null;
                }

                public String queryParam(String name) {
                    return null;
                }

                public String path() {
                    return "/secure-a2a";
                }
            };
            assertEquals(AuthResult.INVALID, manager.validateRequest(noKey).join().result());
        } finally {
            manager.stop().join();
        }
    }

    @Test
    void healthReportsDisabledRedisWhenCacheIsOff() {
        ApiKeyManager manager = ApiKeyManager.fromLoader(new StaticLoader(), options().withEnableCache(false));
        try {
            manager.start().join();
            Map<String, Object> health = manager.health().join();
            assertEquals("disabled", health.get("redis"));
            assertTrue(manager.health().join().containsKey("refresher_running"));
        } finally {
            manager.stop().join();
        }
    }
}

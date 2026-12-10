package ai.stls.core.auth;

import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;

import static ai.stls.core.StlsCoreConstants.ENV_AUTH_REFRESH_INTERVAL;
import static ai.stls.core.auth.AuthConstants.DEFAULT_REFRESH_INTERVAL_SECONDS;

/**
 * Validates API keys against a {@link RedisKeyCache} (with a
 * {@link ApiKeyLoader} as source of truth and a {@link BackgroundRefresher}
 * keeping the cache in sync), and runs an audit hook on every attempt.
 * Port of {@code ApiKeyManager} in python/stls-core and node/stls-core
 * (auth/manager.ts).
 */
public final class ApiKeyManager {

    private final ApiKeyLoader loader;
    private final RedisKeyCache cache;
    private final long refreshInterval;
    private final AuditHook auditHook;
    private final boolean enableCache;
    private BackgroundRefresher refresher;

    public ApiKeyManager(ApiKeyLoader loader, RedisKeyCache cache, ApiKeyManagerOptions options) {
        this.loader = loader;
        this.cache = cache;
        this.refreshInterval = options.refreshInterval() != null ? options.refreshInterval()
                : Long.parseLong(System.getenv().getOrDefault(ENV_AUTH_REFRESH_INTERVAL, String.valueOf(DEFAULT_REFRESH_INTERVAL_SECONDS)));
        this.auditHook = options.auditHook();
        this.enableCache = options.enableCache() == null || options.enableCache();
    }

    // ---- Factory methods ----------------------------------------------------

    public static ApiKeyManager fromLoader(ApiKeyLoader loader, ApiKeyManagerOptions options) {
        String redisUrl = options.redisUrl() != null ? options.redisUrl()
                : System.getenv().getOrDefault("REDIS_URL", "redis://localhost:6379");
        boolean enableCache = options.enableCache() != null ? options.enableCache()
                : !isFalsy(System.getenv().getOrDefault("AUTH_KM_USE_REDIS", "true"));
        String namespace = options.namespace() != null ? options.namespace() : namespaceForLoader(loader);
        RedisKeyCache cache = new RedisKeyCache(RedisKeyCacheOptions.of().withUrl(redisUrl).withNamespace(namespace));
        return new ApiKeyManager(loader, cache, options.withEnableCache(enableCache));
    }

    public static ApiKeyManager fromEnv(ApiKeyManagerOptions options) {
        return fromLoader(ApiKeyLoaderFactory.create(), options);
    }

    public static ApiKeyManager fromEnv() {
        return fromEnv(ApiKeyManagerOptions.of());
    }

    /** Quick factory for test/dev with in-memory keys. */
    public static ApiKeyManager fromStatic(Map<String, StaticKeyProps> keys, boolean useRedis, ApiKeyManagerOptions options) {
        StaticLoader loader = StaticLoader.fromPlaintext(keys);
        return fromLoader(loader, options.withEnableCache(useRedis));
    }

    public static ApiKeyManager fromStatic(Map<String, StaticKeyProps> keys) {
        return fromStatic(keys, true, ApiKeyManagerOptions.of());
    }

    /** Compatibility factory: migrates keys from an existing {@link AuthConfig}. */
    public static ApiKeyManager fromAuthConfig(AuthConfig authConfig, boolean useRedis, ApiKeyManagerOptions options) {
        StaticLoader loader = StaticLoader.fromAuthConfig(authConfig);
        return fromLoader(loader, options.withEnableCache(useRedis));
    }

    public static ApiKeyManager fromAuthConfig(AuthConfig authConfig) {
        return fromAuthConfig(authConfig, true, ApiKeyManagerOptions.of());
    }

    private static boolean isFalsy(String value) {
        String v = value.toLowerCase();
        return v.equals("false") || v.equals("0") || v.equals("no");
    }

    private static String namespaceForLoader(ApiKeyLoader loader) {
        if (loader instanceof StaticLoader) {
            return "stls:static";
        }
        if (loader instanceof FileLoader) {
            return "stls:file";
        }
        if (loader instanceof PostgresLoader) {
            return "stls:pg";
        }
        return "stls";
    }

    // ---- Lifecycle ------------------------------------------------------------

    public CompletableFuture<Void> start() {
        CompletableFuture<Void> ready = enableCache
                ? cache.initialize().thenCompose(v -> initialLoad())
                : CompletableFuture.completedFuture(null);

        return ready.thenCompose(v -> {
            boolean distributed = !isFalsy(System.getenv().getOrDefault("AUTH_REFRESH_DISTRIBUTED", "true"));
            String namespace = enableCache ? namespaceForLoader(loader) : "stls";
            refresher = new BackgroundRefresher(loader, enableCache ? cache : null,
                    BackgroundRefresherOptions.of()
                            .withInterval(refreshInterval)
                            .withDistributed(distributed)
                            .withNamespace(namespace));
            return refresher.start();
        });
    }

    public CompletableFuture<Void> stop() {
        CompletableFuture<Void> refresherStop = refresher != null ? refresher.stop() : CompletableFuture.completedFuture(null);
        return refresherStop
                .thenCompose(v -> enableCache ? cache.closeAsync() : CompletableFuture.completedFuture(null))
                .thenCompose(v -> loader.close());
    }

    // ---- Main validation --------------------------------------------------

    public CompletableFuture<ValidationResult> validate(String rawKey, String endpoint, String remoteAddr, String requestId) {
        Instant ts = Instant.now();
        String keyId = ApiKeyCrypto.hashKey(rawKey);

        CompletableFuture<Boolean> revokedCheck = enableCache ? cache.isRevoked(keyId) : CompletableFuture.completedFuture(false);

        return revokedCheck.thenCompose(revoked -> {
            if (revoked) {
                return CompletableFuture.completedFuture(
                        buildResult(AuthResult.REVOKED, null, keyId, null, endpoint, remoteAddr, requestId, ts));
            }

            return lookup(keyId).thenApply(recordOpt -> {
                if (recordOpt.isEmpty()) {
                    return buildResult(AuthResult.INVALID, null, keyId, null, endpoint, remoteAddr, requestId, ts);
                }
                KeyRecord record = recordOpt.get();

                if (record.isExpired()) {
                    return buildResult(AuthResult.EXPIRED, null, keyId, record.clientId(), endpoint, remoteAddr, requestId, ts);
                }
                if (!record.allowsEndpoint(endpoint)) {
                    return buildResult(AuthResult.SCOPE_DENIED, null, keyId, record.clientId(), endpoint, remoteAddr, requestId, ts);
                }
                return buildResult(AuthResult.OK, record, keyId, record.clientId(), endpoint, remoteAddr, requestId, ts);
            });
        });
    }

    public CompletableFuture<ValidationResult> validate(String rawKey, String endpoint) {
        return validate(rawKey, endpoint, "", "");
    }

    /** Convenience overload: extracts the key from a {@link RequestLike} (X-API-Key header or ?api_key=). */
    public CompletableFuture<ValidationResult> validateRequest(RequestLike request) {
        String rawKey = firstNonEmpty(request.header("x-api-key"), request.queryParam("api_key"));
        String endpoint = request.path();
        String remoteAddr = request.remoteAddr() != null ? request.remoteAddr() : firstForwardedFor(request.header("x-forwarded-for"));
        String requestId = orEmpty(request.header("x-request-id"));

        if (rawKey == null || rawKey.isEmpty()) {
            Instant ts = Instant.now();
            AuditEntry audit = new AuditEntry(ts, null, null, endpoint, AuthResult.INVALID, remoteAddr, requestId);
            emitAudit(audit);
            return CompletableFuture.completedFuture(new ValidationResult(AuthResult.INVALID, null, audit));
        }

        return validate(rawKey, endpoint, remoteAddr, requestId);
    }

    private static String firstNonEmpty(String a, String b) {
        if (a != null && !a.isEmpty()) {
            return a;
        }
        return b;
    }

    private static String firstForwardedFor(String header) {
        if (header == null || header.isEmpty()) {
            return "";
        }
        return header.split(",")[0].trim();
    }

    private static String orEmpty(String value) {
        return value != null ? value : "";
    }

    // ---- Manual key management (admin API) ---------------------------------

    public CompletableFuture<Void> revoke(String keyId) {
        return enableCache ? cache.revoke(keyId) : CompletableFuture.completedFuture(null);
    }

    public CompletableFuture<Void> addKey(KeyRecord record) {
        return enableCache ? cache.set(record) : CompletableFuture.completedFuture(null);
    }

    public CompletableFuture<Map<String, Object>> health() {
        CompletableFuture<Boolean> redisOk = enableCache ? cache.ping() : CompletableFuture.completedFuture(null);
        CompletableFuture<Map<String, Object>> cacheStats = enableCache ? cache.stats() : CompletableFuture.completedFuture(Map.of());

        return redisOk.thenCombine(cacheStats, (ok, stats) -> {
            String redisStatus = !enableCache ? "disabled" : (Boolean.TRUE.equals(ok) ? "ok" : "error");
            boolean refresherRunning = refresher != null && refresher.running();
            boolean overall = (redisStatus.equals("ok") || redisStatus.equals("disabled")) && refresherRunning;

            Map<String, Object> result = new java.util.LinkedHashMap<>();
            result.put("status", overall ? "ok" : "degraded");
            result.put("auth_manager", "ok");
            result.put("redis", redisStatus);
            result.put("loader", loader.getClass().getSimpleName());
            result.put("refresher_running", refresherRunning);
            result.putAll(stats);
            return result;
        });
    }

    // ---- Internal helpers -----------------------------------------------------

    private CompletableFuture<Void> initialLoad() {
        return loader.loadAll()
                .thenCompose(records -> !records.isEmpty() ? cache.bulkReload(records).thenApply(n -> (Void) null)
                        : CompletableFuture.completedFuture((Void) null))
                .exceptionally(error -> null); // best-effort, same as Python/Node
    }

    private CompletableFuture<Optional<KeyRecord>> lookup(String keyId) {
        CompletableFuture<Optional<KeyRecord>> cached = enableCache ? cache.get(keyId) : CompletableFuture.completedFuture(Optional.empty());

        return cached.thenCompose(cachedOpt -> {
            if (cachedOpt.isPresent()) {
                return CompletableFuture.completedFuture(cachedOpt);
            }
            return loader.loadOne(keyId).thenCompose(loaded -> {
                if (loaded.isPresent() && enableCache) {
                    return cache.set(loaded.get()).thenApply(v -> loaded);
                }
                return CompletableFuture.completedFuture(loaded);
            });
        });
    }

    private ValidationResult buildResult(AuthResult result, KeyRecord record, String keyId, String clientId,
            String endpoint, String remoteAddr, String requestId, Instant ts) {
        AuditEntry audit = new AuditEntry(ts, keyId, clientId, endpoint, result, remoteAddr, requestId);
        emitAudit(audit); // fire-and-forget, does not block the response
        return new ValidationResult(result, record, audit);
    }

    private void emitAudit(AuditEntry audit) {
        if (auditHook != null) {
            try {
                auditHook.onAudit(audit).exceptionally(error -> null); // isolated — an error in the hook must not propagate
            } catch (RuntimeException e) {
                // isolated
            }
        }
    }
}

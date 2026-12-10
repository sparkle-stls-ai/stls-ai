package ai.stls.core.auth;

/**
 * Options for {@link ApiKeyManager}. Port of the TS
 * {@code ApiKeyManagerOptions} interface (auth/manager.ts), merged with
 * the {@code redisUrl}/{@code namespace} fields TS adds via an
 * intersection type only on the {@code fromLoader}-family static
 * factories — harmless here on the plain constructor path too, which
 * simply ignores them.
 *
 * <p>{@code auditHook}: {@link #of()} already sets this to
 * {@link AuditHooks#defaultHook()} (unlike TS, where an
 * explicitly-undefined option is distinguishable from an omitted one —
 * Java records can't make that distinction, so the default is resolved
 * eagerly instead of lazily; behaviorally equivalent, since
 * {@code defaultHook()} has no side effects of its own). Call
 * {@code withAuditHook(null)} to disable auditing entirely.
 */
public record ApiKeyManagerOptions(
        Long refreshInterval,
        AuditHook auditHook,
        Boolean enableCache,
        String redisUrl,
        String namespace) {

    public static ApiKeyManagerOptions of() {
        return new ApiKeyManagerOptions(null, AuditHooks.defaultHook(), null, null, null);
    }

    public ApiKeyManagerOptions withRefreshInterval(long refreshInterval) {
        return new ApiKeyManagerOptions(refreshInterval, auditHook, enableCache, redisUrl, namespace);
    }

    /** Pass {@code null} to disable auditing entirely. */
    public ApiKeyManagerOptions withAuditHook(AuditHook auditHook) {
        return new ApiKeyManagerOptions(refreshInterval, auditHook, enableCache, redisUrl, namespace);
    }

    public ApiKeyManagerOptions withEnableCache(boolean enableCache) {
        return new ApiKeyManagerOptions(refreshInterval, auditHook, enableCache, redisUrl, namespace);
    }

    public ApiKeyManagerOptions withRedisUrl(String redisUrl) {
        return new ApiKeyManagerOptions(refreshInterval, auditHook, enableCache, redisUrl, namespace);
    }

    public ApiKeyManagerOptions withNamespace(String namespace) {
        return new ApiKeyManagerOptions(refreshInterval, auditHook, enableCache, redisUrl, namespace);
    }
}

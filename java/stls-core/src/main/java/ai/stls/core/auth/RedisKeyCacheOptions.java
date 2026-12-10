package ai.stls.core.auth;

/**
 * Options for {@link RedisKeyCache}. Port of the TS constructor options
 * of {@code RedisKeyCache} (auth/store.ts).
 */
public record RedisKeyCacheOptions(String url, Long keyTtl, String namespace) {

    public static RedisKeyCacheOptions of() {
        return new RedisKeyCacheOptions(null, null, null);
    }

    public RedisKeyCacheOptions withUrl(String url) {
        return new RedisKeyCacheOptions(url, keyTtl, namespace);
    }

    public RedisKeyCacheOptions withKeyTtl(long keyTtl) {
        return new RedisKeyCacheOptions(url, keyTtl, namespace);
    }

    public RedisKeyCacheOptions withNamespace(String namespace) {
        return new RedisKeyCacheOptions(url, keyTtl, namespace);
    }
}

package ai.stls.core.auth;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.lettuce.core.RedisClient;
import io.lettuce.core.RedisURI;
import io.lettuce.core.ScriptOutputType;
import io.lettuce.core.SetArgs;
import io.lettuce.core.api.StatefulRedisConnection;
import io.lettuce.core.api.async.RedisAsyncCommands;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;

import static ai.stls.core.StlsCoreConstants.ENV_AUTH_KEY_TTL;
import static ai.stls.core.auth.AuthConstants.DEFAULT_KEY_TTL_SECONDS;

/**
 * Redis-backed {@link KeyRecord} cache, with revocation and a
 * distributed lock for {@link BackgroundRefresher}. Port of
 * {@code RedisKeyCache} in python/stls-core and node/stls-core
 * (auth/store.ts).
 *
 * <p>Redis key layout identical to Python/Node (configurable namespace):
 * <pre>{@code
 *   {ns}:key:{key_id}   -> JSON(KeyRecord), TTL = expiresAt or keyTtl
 *   {ns}:revoked        -> SET of revoked key_ids
 *   {ns}:keys:index     -> SET of all known key_ids
 * }</pre>
 *
 * <p><b>No MULTI/EXEC here</b>, unlike Node's own store.ts: node-redis's
 * {@code client.multi()} batches commands client-side and sends them as
 * one pipelined block, safe to use even on a connection shared with
 * other concurrent callers. Lettuce's MULTI/EXEC is instead
 * connection-scoped state — issuing it on a connection also used
 * concurrently by other calls on this same cache risks one operation's
 * commands landing inside another's transaction. Every write here was
 * already "best-effort" on the Python/Node side too (errors caught and
 * silently ignored, see each method below) — none of them need true
 * atomicity, only eventual consistency — so this port simply issues the
 * two-or-three commands of each operation sequentially instead. The one
 * place genuine atomicity matters ({@link #releaseLock}, a
 * compare-and-delete) uses a single Lua {@code EVAL}, which is atomic on
 * Redis itself and has no connection-sharing hazard at all.
 */
public final class RedisKeyCache implements AutoCloseable {

    private static final ObjectMapper JSON = new ObjectMapper();

    private final String url;
    private final long keyTtl;
    private final String namespace;
    private final String keyPrefix;
    private final String revokedSet;
    private final String indexSet;

    private RedisClient client;
    private StatefulRedisConnection<String, String> connection;
    private RedisAsyncCommands<String, String> async;

    public RedisKeyCache(RedisKeyCacheOptions options) {
        this.url = options.url() != null ? options.url()
                : System.getenv().getOrDefault("REDIS_URL", "redis://localhost:6379");
        this.keyTtl = options.keyTtl() != null ? options.keyTtl()
                : Long.parseLong(System.getenv().getOrDefault(ENV_AUTH_KEY_TTL, String.valueOf(DEFAULT_KEY_TTL_SECONDS)));
        this.namespace = options.namespace() != null ? options.namespace()
                : System.getenv().getOrDefault("AUTH_REDIS_NS", "stls");
        this.keyPrefix = namespace + ":key:";
        this.revokedSet = namespace + ":revoked";
        this.indexSet = namespace + ":keys:index";
    }

    public RedisKeyCache() {
        this(RedisKeyCacheOptions.of());
    }

    // ---- Lifecycle --------------------------------------------------------------

    public synchronized CompletableFuture<Void> initialize() {
        if (connection != null) {
            return CompletableFuture.completedFuture(null);
        }
        client = RedisClient.create(RedisURI.create(url));
        connection = client.connect();
        async = connection.async();
        return async.ping().toCompletableFuture().thenApply(reply -> null);
    }

    @Override
    public synchronized void close() {
        closeAsync().join();
    }

    public synchronized CompletableFuture<Void> closeAsync() {
        if (connection == null) {
            return CompletableFuture.completedFuture(null);
        }
        connection.close();
        CompletableFuture<Void> shutdown = client.shutdownAsync().toCompletableFuture();
        connection = null;
        async = null;
        client = null;
        return shutdown;
    }

    private CompletableFuture<RedisAsyncCommands<String, String>> ensureConnected() {
        if (async != null) {
            return CompletableFuture.completedFuture(async);
        }
        return initialize().thenApply(v -> async);
    }

    private String keyOf(String keyId) {
        return keyPrefix + keyId;
    }

    // ---- Single-record operations ------------------------------------------------

    public CompletableFuture<Optional<KeyRecord>> get(String keyId) {
        return ensureConnected()
                .thenCompose(cmd -> cmd.get(keyOf(keyId)).toCompletableFuture())
                .handle((raw, error) -> {
                    if (error != null || raw == null) {
                        return Optional.<KeyRecord>empty();
                    }
                    try {
                        return Optional.of(KeyRecord.fromDict(parseDict(raw)));
                    } catch (Exception e) {
                        return Optional.<KeyRecord>empty();
                    }
                });
    }

    public CompletableFuture<Void> set(KeyRecord record) {
        long ttl = computeTtl(record);
        if (ttl <= 0) {
            return CompletableFuture.completedFuture(null); // already expired: do not write to the cache
        }

        String json;
        try {
            json = JSON.writeValueAsString(record.toDict());
        } catch (Exception e) {
            return CompletableFuture.completedFuture(null); // best-effort, same as Python/Node
        }

        return ensureConnected()
                .thenCompose(cmd -> cmd.set(keyOf(record.keyId()), json, SetArgs.Builder.ex(ttl)).toCompletableFuture()
                        .thenCompose(reply -> cmd.sadd(indexSet, record.keyId()).toCompletableFuture()))
                .handle((reply, error) -> null); // best-effort
    }

    public CompletableFuture<Void> delete(String keyId) {
        return ensureConnected()
                .thenCompose(cmd -> cmd.del(keyOf(keyId)).toCompletableFuture()
                        .thenCompose(reply -> cmd.srem(indexSet, keyId).toCompletableFuture()))
                .handle((reply, error) -> null);
    }

    // ---- Revocation -------------------------------------------------------------

    public CompletableFuture<Void> revoke(String keyId) {
        return ensureConnected()
                .thenCompose(cmd -> cmd.sadd(revokedSet, keyId).toCompletableFuture()
                        .thenCompose(r1 -> cmd.del(keyOf(keyId)).toCompletableFuture())
                        .thenCompose(r2 -> cmd.srem(indexSet, keyId).toCompletableFuture()))
                .handle((reply, error) -> null);
    }

    public CompletableFuture<Boolean> isRevoked(String keyId) {
        return ensureConnected()
                .thenCompose(cmd -> cmd.sismember(revokedSet, keyId).toCompletableFuture())
                .handle((isMember, error) -> error != null ? false : isMember); // fail-open: don't block the service if Redis errors out
    }

    public CompletableFuture<Void> unrevoke(String keyId) {
        return ensureConnected()
                .thenCompose(cmd -> cmd.srem(revokedSet, keyId).toCompletableFuture())
                .handle((reply, error) -> null);
    }

    // ---- Bulk operations (used by BackgroundRefresher) ---------------------------

    public CompletableFuture<Integer> bulkReload(List<KeyRecord> records) {
        if (records.isEmpty()) {
            return CompletableFuture.completedFuture(0);
        }
        Set<String> newIds = new LinkedHashSet<>();
        for (KeyRecord record : records) {
            newIds.add(record.keyId());
        }

        return ensureConnected().thenCompose(cmd -> cmd.smembers(indexSet).toCompletableFuture()
                .thenCompose(oldIds -> {
                    CompletableFuture<Object> chain = CompletableFuture.completedFuture(null);
                    for (KeyRecord record : records) {
                        long ttl = computeTtl(record);
                        if (ttl <= 0) {
                            continue;
                        }
                        String json;
                        try {
                            json = JSON.writeValueAsString(record.toDict());
                        } catch (Exception e) {
                            continue;
                        }
                        chain = chain
                                .thenCompose(ignored -> cmd.set(keyOf(record.keyId()), json, SetArgs.Builder.ex(ttl)).toCompletableFuture())
                                .thenCompose(ignored -> cmd.sadd(indexSet, record.keyId()).toCompletableFuture().thenApply(v -> (Object) null));
                    }
                    for (String staleId : oldIds) {
                        if (newIds.contains(staleId)) {
                            continue;
                        }
                        chain = chain
                                .thenCompose(ignored -> cmd.del(keyOf(staleId)).toCompletableFuture())
                                .thenCompose(ignored -> cmd.srem(indexSet, staleId).toCompletableFuture().thenApply(v -> (Object) null));
                    }
                    return chain;
                })
                .handle((ignored, error) -> error == null ? records.size() : 0));
    }

    public CompletableFuture<Set<String>> listAllIds() {
        return ensureConnected()
                .thenCompose(cmd -> cmd.smembers(indexSet).toCompletableFuture())
                .handle((ids, error) -> error == null ? Set.copyOf(ids) : Set.<String>of());
    }

    public CompletableFuture<Set<String>> listRevokedIds() {
        return ensureConnected()
                .thenCompose(cmd -> cmd.smembers(revokedSet).toCompletableFuture())
                .handle((ids, error) -> error == null ? Set.copyOf(ids) : Set.<String>of());
    }

    public CompletableFuture<Void> flushAllKeys() {
        return ensureConnected().thenCompose(cmd -> cmd.smembers(indexSet).toCompletableFuture()
                .thenCompose(ids -> {
                    CompletableFuture<Object> chain = CompletableFuture.completedFuture(null);
                    for (String id : ids) {
                        chain = chain.thenCompose(ignored -> cmd.del(keyOf(id)).toCompletableFuture().thenApply(v -> (Object) null));
                    }
                    return chain.thenCompose(ignored -> cmd.del(indexSet).toCompletableFuture());
                })
                .handle((ignored, error) -> null));
    }

    // ---- Diagnostics --------------------------------------------------------------

    public CompletableFuture<Boolean> ping() {
        return ensureConnected()
                .thenCompose(cmd -> cmd.ping().toCompletableFuture())
                .handle((reply, error) -> error == null && "PONG".equals(reply));
    }

    public CompletableFuture<Map<String, Object>> stats() {
        return ensureConnected().thenCompose(cmd -> listAllIds().thenCompose(allIds ->
                listRevokedIds().thenApply(revokedIds -> {
                    Map<String, Object> result = new LinkedHashMap<>();
                    result.put("cached_keys", allIds.size());
                    result.put("revoked_keys", revokedIds.size());
                    result.put("redis_url", sanitizeUrl(url));
                    result.put("key_ttl", keyTtl);
                    result.put("namespace", namespace);
                    return result;
                })));
    }

    // ---- Distributed lock (used by BackgroundRefresher) --------------------------

    /** {@code SET lockKey nodeId NX EX ttlSeconds} — atomic, no race condition. */
    public CompletableFuture<Boolean> tryAcquireLock(String lockKey, String nodeId, long ttlSeconds) {
        return ensureConnected()
                .thenCompose(cmd -> cmd.set(lockKey, nodeId, SetArgs.Builder.nx().ex(ttlSeconds)).toCompletableFuture())
                .handle((reply, error) -> error == null && reply != null); // fail-open: proceed without the lock if Redis is unreachable
    }

    private static final String RELEASE_LOCK_SCRIPT =
            "if redis.call('get', KEYS[1]) == ARGV[1] then " +
                    "return redis.call('del', KEYS[1]) " +
                    "else " +
                    "return 0 " +
                    "end";

    /** Releases the lock only if still held by this node (atomic check + delete via Lua). */
    public CompletableFuture<Void> releaseLock(String lockKey, String nodeId) {
        return ensureConnected()
                .thenCompose(cmd -> cmd.<Long>eval(RELEASE_LOCK_SCRIPT, ScriptOutputType.INTEGER,
                        new String[]{lockKey}, nodeId).toCompletableFuture())
                .handle((reply, error) -> null); // best-effort
    }

    // ---- Internal helpers ---------------------------------------------------------

    private long computeTtl(KeyRecord record) {
        if (record.expiresAt() == null) {
            return keyTtl;
        }
        long remaining = record.expiresAt().getEpochSecond() - Instant.now().getEpochSecond();
        return Math.min(remaining, keyTtl);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> parseDict(String raw) throws Exception {
        return JSON.readValue(raw, Map.class);
    }

    private static String sanitizeUrl(String url) {
        try {
            java.net.URI uri = java.net.URI.create(url);
            String userInfo = uri.getUserInfo();
            if (userInfo == null || !userInfo.contains(":")) {
                return url;
            }
            String user = userInfo.substring(0, userInfo.indexOf(':'));
            String rebuilt = uri.getScheme() + "://" + user + ":***@" + uri.getHost()
                    + (uri.getPort() != -1 ? ":" + uri.getPort() : "")
                    + (uri.getPath() != null ? uri.getPath() : "");
            return rebuilt;
        } catch (Exception e) {
            return url;
        }
    }
}

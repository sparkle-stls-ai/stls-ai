package ai.stls.core.session;

import ai.stls.core.atrest.AtRestCipher;
import ai.stls.core.crypto.DerivedKeys;
import ai.stls.core.crypto.StlsDirection;
import ai.stls.core.crypto.StlsTransport;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.lettuce.core.GetExArgs;
import io.lettuce.core.RedisClient;
import io.lettuce.core.RedisURI;
import io.lettuce.core.SetArgs;
import io.lettuce.core.api.StatefulRedisConnection;
import io.lettuce.core.api.async.RedisAsyncCommands;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;

import static ai.stls.core.StlsCoreConstants.ENV_CORE_ATREST_KEY;

/**
 * Redis-backed {@link SessionCache}. Port of the {@code RedisSessionCache}
 * backend from python/stls-core's stls_core_session.py and node/stls-core's
 * session-redis.ts.
 *
 * Redis layout identical to Python/Node, to stay interoperable on a Redis
 * instance shared between Java/Python/Node clients/servers:
 *
 * <pre>
 *   {prefix}:{session_id}  ->  JSON string, optionally AES-256-GCM-sealed
 *                              as a whole (see below)
 *                              TTL = ttlSeconds (idle, sliding)
 *
 *   JSON:
 *     {
 *       "enc_aes_key":  "&lt;base64&gt;",
 *       "dec_aes_key":  "&lt;base64&gt;",
 *       "enc_hmac_key": "&lt;base64&gt;",
 *       "dec_hmac_key": "&lt;base64&gt;",
 *       "kid":          "&lt;kid&gt;",
 *       "created_at":   &lt;unix timestamp float&gt;,
 *       "direction":    "c2s" | "s2c" (omitted for the single-shared-key mode)
 *     }
 * </pre>
 *
 * Only the already-HKDF-derived AES/HMAC keys are stored — the raw
 * session key passed to {@link #put} is never persisted. {@code
 * direction} is a plain lowercase string on the wire, matching Python's
 * str literal / Node's {@code "c2s" | "s2c"} union type — {@link
 * StlsDirection} itself stays Jackson-agnostic, so the conversion is
 * done locally in this class. See issue #20.
 *
 * If {@code STLS_CORE_ATREST_KEY} is set, this JSON is AES-256-GCM-sealed
 * as a whole ({@link AtRestCipher}) before SET and opened after GET —
 * independent of Redis's own at-rest settings. If unset, the JSON above
 * is stored in the clear, as before encryption-at-rest existed (a
 * warning is logged once, at {@link #connect}). See issue #20.
 *
 * Built on Lettuce (async, {@code CompletableFuture}-friendly) rather
 * than a blocking client — same role as Node's {@code redis} package
 * (a hard dependency there too, unlike Python's optional {@code [redis]}
 * extra).
 */
public final class RedisSessionCache implements SessionCache, AutoCloseable {

    private static final System.Logger LOGGER = System.getLogger(RedisSessionCache.class.getName());
    private static final ObjectMapper JSON = new ObjectMapper().setSerializationInclusion(JsonInclude.Include.NON_NULL);

    private final RedisClient client;
    private final StatefulRedisConnection<String, String> connection;
    private final RedisAsyncCommands<String, String> async;
    private final String prefix;
    private final long ttlSeconds;
    private final long maxAgeSeconds;
    private final AtRestCipher cipher;

    private RedisSessionCache(
            RedisClient client,
            StatefulRedisConnection<String, String> connection,
            String prefix,
            long ttlSeconds,
            long maxAgeSeconds,
            AtRestCipher cipher) {
        this.client = client;
        this.connection = connection;
        this.async = connection.async();
        this.prefix = prefix;
        this.ttlSeconds = ttlSeconds;
        this.maxAgeSeconds = maxAgeSeconds;
        this.cipher = cipher;
    }

    public static RedisSessionCache connect(RedisSessionCacheOptions options) {
        RedisClient client = RedisClient.create(RedisURI.create(
                options.url() != null ? options.url() : "redis://localhost:6379"));
        StatefulRedisConnection<String, String> connection = client.connect();

        AtRestCipher cipher = AtRestCipher.fromEnv("stls-core/session-cache");
        if (cipher == null) {
            LOGGER.log(System.Logger.Level.WARNING,
                    "RedisSessionCache: {0} is not set — session cache entries are stored in plaintext (see issue #20).",
                    ENV_CORE_ATREST_KEY);
        }

        return new RedisSessionCache(
                client,
                connection,
                options.prefix() != null ? options.prefix() : "stls:sc",
                options.ttlSeconds() != null ? options.ttlSeconds() : 3600,
                options.maxAgeSeconds() != null ? options.maxAgeSeconds() : 0,
                cipher);
    }

    public static RedisSessionCache connect() {
        return connect(RedisSessionCacheOptions.of());
    }

    /** Closes the Redis connection asynchronously. Call on process shutdown. */
    public CompletableFuture<Void> closeAsync() {
        connection.close();
        return client.shutdownAsync().toCompletableFuture();
    }

    /** Synchronous {@link AutoCloseable} counterpart of {@link #closeAsync}, for try-with-resources. */
    @Override
    public void close() {
        closeAsync().join();
    }

    private String key(String sessionId) {
        return prefix + ":" + sessionId;
    }

    private record RedisSessionPayload(
            @JsonProperty("enc_aes_key") String encAesKey,
            @JsonProperty("dec_aes_key") String decAesKey,
            @JsonProperty("enc_hmac_key") String encHmacKey,
            @JsonProperty("dec_hmac_key") String decHmacKey,
            @JsonProperty("kid") String kid,
            @JsonProperty("created_at") double createdAt,
            @JsonProperty("direction") String direction) {
    }

    private static String directionToWire(StlsDirection direction) {
        if (direction == null) {
            return null;
        }
        return direction == StlsDirection.C2S ? "c2s" : "s2c";
    }

    private static StlsDirection directionFromWire(String wire) {
        if ("c2s".equals(wire)) {
            return StlsDirection.C2S;
        }
        if ("s2c".equals(wire)) {
            return StlsDirection.S2C;
        }
        return null; // missing, or written before "direction" existed, or by a peer that never sets it.
    }

    @Override
    public CompletableFuture<Void> put(String sessionId, String kid, byte[] sessionKey, StlsDirection direction) {
        // Derives the AES/HMAC keys once and discards sessionKey — only the
        // derived keys below are ever written to Redis (issue #20).
        DerivedKeys derived = StlsTransport.deriveKeys(sessionKey, direction);
        RedisSessionPayload payload = new RedisSessionPayload(
                Base64.getEncoder().encodeToString(derived.encAesKey()),
                Base64.getEncoder().encodeToString(derived.decAesKey()),
                Base64.getEncoder().encodeToString(derived.encHmacKey()),
                Base64.getEncoder().encodeToString(derived.decHmacKey()),
                kid,
                System.currentTimeMillis() / 1000.0,
                directionToWire(direction));

        byte[] plaintext;
        try {
            plaintext = JSON.writeValueAsBytes(payload);
        } catch (Exception e) {
            return CompletableFuture.failedFuture(
                    new IllegalStateException("RedisSessionCache.put: failed to serialize payload: " + e.getMessage(), e));
        }
        String value = cipher != null
                ? Base64.getEncoder().encodeToString(cipher.seal(plaintext))
                : new String(plaintext, StandardCharsets.UTF_8);

        return async.set(key(sessionId), value, SetArgs.Builder.ex(ttlSeconds))
                .toCompletableFuture()
                .thenApply(reply -> null);
    }

    @Override
    public CompletableFuture<Optional<StlsTransport>> get(String sessionId) {
        // GETEX: returns the value AND renews the TTL (sliding idle timeout).
        return async.getex(key(sessionId), GetExArgs.Builder.ex(ttlSeconds))
                .toCompletableFuture()
                .thenCompose(raw -> {
                    if (raw == null) {
                        return CompletableFuture.completedFuture(Optional.<StlsTransport>empty());
                    }

                    RedisSessionPayload data;
                    try {
                        byte[] plaintext = cipher != null
                                ? cipher.open(Base64.getDecoder().decode(raw))
                                : raw.getBytes(StandardCharsets.UTF_8);
                        data = JSON.readValue(plaintext, RedisSessionPayload.class);
                    } catch (Exception e) {
                        // Corrupted/tampered/wrong-KEK payload — fail closed, same as Python/Node.
                        return CompletableFuture.completedFuture(Optional.<StlsTransport>empty());
                    }

                    if (maxAgeSeconds > 0) {
                        double age = System.currentTimeMillis() / 1000.0 - data.createdAt();
                        if (age > maxAgeSeconds) {
                            return async.del(key(sessionId)).toCompletableFuture()
                                    .thenApply(n -> Optional.<StlsTransport>empty());
                        }
                    }

                    DerivedKeys derived = new DerivedKeys(
                            Base64.getDecoder().decode(data.encAesKey()),
                            Base64.getDecoder().decode(data.decAesKey()),
                            Base64.getDecoder().decode(data.encHmacKey()),
                            Base64.getDecoder().decode(data.decHmacKey()));
                    StlsTransport transport = StlsTransport.fromDerivedKeys(derived, sessionId, directionFromWire(data.direction()));
                    return CompletableFuture.completedFuture(Optional.of(transport));
                });
    }

    @Override
    public CompletableFuture<Boolean> remove(String sessionId) {
        return async.del(key(sessionId)).toCompletableFuture().thenApply(deleted -> deleted > 0);
    }

    @Override
    public CompletableFuture<Integer> purgeExpired() {
        // Redis handles eviction automatically via TTL — no-op, same as Python/Node.
        return CompletableFuture.completedFuture(0);
    }

    @Override
    public CompletableFuture<Integer> size() {
        // KEYS is O(N) — acceptable for diagnostics, not for the hot path (same as Python/Node).
        return async.keys(prefix + ":*").toCompletableFuture().thenApply(List::size);
    }

    /**
     * Non-mutating: unlike {@link #get} (GETEX), never renews the TTL —
     * just answers the question, via a plain GET. EXISTS alone isn't
     * enough: Redis's own TTL evicts a session past its idle window,
     * but max-age is an application-level check {@code get()} applies
     * on read, which EXISTS knows nothing about — so EXISTS could say
     * {@code true} for a session get() would already refuse to return
     * (external review finding, 2026-12). A malformed/undecryptable
     * entry is treated as absent, same as {@code get()} does.
     */
    @Override
    public CompletableFuture<Boolean> has(String sessionId) {
        return async.get(key(sessionId)).toCompletableFuture().thenApply(raw -> {
            if (raw == null) {
                return false;
            }
            if (maxAgeSeconds <= 0) {
                return true;
            }
            RedisSessionPayload data;
            try {
                byte[] plaintext = cipher != null
                        ? cipher.open(Base64.getDecoder().decode(raw))
                        : raw.getBytes(StandardCharsets.UTF_8);
                data = JSON.readValue(plaintext, RedisSessionPayload.class);
            } catch (Exception e) {
                return false;
            }
            double age = System.currentTimeMillis() / 1000.0 - data.createdAt();
            return age <= maxAgeSeconds;
        });
    }
}

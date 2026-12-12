package ai.stls.core.antireplay;

import io.lettuce.core.RedisClient;
import io.lettuce.core.RedisURI;
import io.lettuce.core.SetArgs;
import io.lettuce.core.api.StatefulRedisConnection;
import io.lettuce.core.api.async.RedisAsyncCommands;

import java.util.HexFormat;
import java.util.concurrent.CompletableFuture;

/**
 * Redis backend for the anti-replay window (issue #100), for
 * multi-replica server deployments. Port of python/stls-core's
 * {@code RedisAntiReplayWindow} (stls_core_anti_replay.py) and
 * node/stls-core's {@code RedisAntiReplayWindow} (anti-replay-redis.ts).
 * Same split as {@code SessionCache}/{@code RedisSessionCache}.
 *
 * Redis layout: {@code {prefix}:{sessionId}:{ivHex} -> "1"}, TTL =
 * windowSeconds.
 *
 * {@link #checkAndMark} uses SET NX EX in a single round trip —
 * atomically both the "has this been seen" check and the "mark it
 * seen" write, so two concurrent requests (even on different replicas)
 * replaying the same envelope can never both pass.
 */
public final class RedisAntiReplayWindow implements AntiReplayWindow, AutoCloseable {

    private static final System.Logger LOGGER = System.getLogger(RedisAntiReplayWindow.class.getName());

    private final RedisClient client;
    private final StatefulRedisConnection<String, String> connection;
    private final RedisAsyncCommands<String, String> async;
    private final String prefix;
    private final long windowSeconds;

    private RedisAntiReplayWindow(
            RedisClient client, StatefulRedisConnection<String, String> connection, String prefix, long windowSeconds) {
        this.client = client;
        this.connection = connection;
        this.async = connection.async();
        this.prefix = prefix;
        this.windowSeconds = windowSeconds;
    }

    public static RedisAntiReplayWindow connect(RedisAntiReplayWindowOptions options) {
        long windowSeconds = options.windowSeconds() != null ? options.windowSeconds() : 300;
        if (windowSeconds <= 0) {
            throw new IllegalArgumentException(
                    "RedisAntiReplayWindow windowSeconds must be a positive integer, got " + windowSeconds);
        }

        RedisClient client = RedisClient.create(RedisURI.create(
                options.url() != null ? options.url() : "redis://localhost:6379"));
        StatefulRedisConnection<String, String> connection = client.connect();

        return new RedisAntiReplayWindow(
                client, connection, options.prefix() != null ? options.prefix() : "stls:ar", windowSeconds);
    }

    public static RedisAntiReplayWindow connect() {
        return connect(RedisAntiReplayWindowOptions.of());
    }

    private String key(String sessionId, byte[] iv) {
        return prefix + ":" + sessionId + ":" + HexFormat.of().formatHex(iv);
    }

    @Override
    public CompletableFuture<Boolean> checkAndMark(String sessionId, byte[] iv) {
        return async.set(key(sessionId, iv), "1", SetArgs.Builder.nx().ex(windowSeconds))
                .toCompletableFuture()
                .thenApply(accepted -> {
                    if (accepted == null) {
                        LOGGER.log(System.Logger.Level.WARNING,
                                "RedisAntiReplayWindow: replay detected for sessionId={0}", sessionId);
                        return false;
                    }
                    return true;
                });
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
}

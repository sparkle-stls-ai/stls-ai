package ai.stls.core.providers.arqit;

import ai.stls.core.atrest.AtRestCipher;
import io.lettuce.core.GetExArgs;
import io.lettuce.core.RedisClient;
import io.lettuce.core.RedisURI;
import io.lettuce.core.SetArgs;
import io.lettuce.core.api.StatefulRedisConnection;
import io.lettuce.core.api.sync.RedisCommands;
import io.lettuce.core.codec.ByteArrayCodec;
import io.lettuce.core.codec.RedisCodec;
import io.lettuce.core.codec.StringCodec;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * Redis-backed {@link ArqitKeyStore} for multi-instance deployments
 * (Cloud Run, GKE, ...). Port of {@code RedisArqitKeyStore} in
 * python/stls-core's {@code stls_core_providers_keystore.py}.
 *
 * <p>Redis structures used (prefix {@code "stls:ks:{namespace}"}):
 * <pre>{@code
 *   stls:ks:{ns}:key:{kid}   STRING  key_data (bytes), optionally
 *                                    AES-256-GCM-sealed as a whole when
 *                                    STLS_CORE_ATREST_KEY is set
 *                                    TTL = pendingTtl while pending,
 *                                    TTL = sessionTtl after markDelivered()
 *   stls:ks:{ns}:pending     ZSET    score = UNIX timestamp (seconds)
 *                                    member = kid
 * }</pre>
 *
 * <p>Deliberately uses its own dedicated {@code byte[]}-valued
 * connection (via {@link ByteArrayCodec}, same role as Python's
 * {@code decode_responses=False}) rather than reusing any
 * String-valued connection elsewhere in this port — key material is
 * raw crypto bytes, not text.
 *
 * <p><b>No MULTI/EXEC here</b>, for the same reason as
 * {@code ai.stls.core.auth.RedisKeyCache}: Lettuce's MULTI/EXEC is
 * connection-scoped, unlike redis-py's per-call pipeline (which gets
 * its own connection from the pool each time) — issuing it on a
 * connection potentially shared by concurrent callers on this same
 * store risks one operation's commands landing inside another's
 * transaction. Every write here was already a best-effort pair of
 * commands on the Python side too (passive cleanup tolerates the gap),
 * so true atomicity was never required — commands are simply issued
 * sequentially instead.
 */
public final class RedisArqitKeyStore implements ArqitKeyStore, AutoCloseable {

    private static final String PREFIX_KEY = "stls:ks:%s:key:%s";
    private static final String PREFIX_PENDING = "stls:ks:%s:pending";
    private static final String PREFIX_OWNER_LOCK = "stls:ks:%s:owner-lock";

    private final String namespace;
    private final long pendingTtlSeconds;
    private final long sessionTtlSeconds;
    private final boolean zremOnDeliver;
    private final AtRestCipher cipher;

    private final RedisClient client;
    private final StatefulRedisConnection<String, byte[]> connection;
    private final RedisCommands<String, byte[]> commands;

    /**
     * @param zremOnDeliver if true, {@link #markDelivered} removes the
     *   kid from the pending ZSET after delivery (correct for the
     *   client role, where each process is independent and the key
     *   must not be reused by subsequent runs). If false (server
     *   role), the kid remains in the pending ZSET so sibling replicas
     *   can find it; deduplication then relies on each instance's own
     *   in-memory delivered-set (see {@link KeySessionProviderArqit}).
     */
    public RedisArqitKeyStore(String redisUrl, String namespace, long pendingTtlSeconds,
            long sessionTtlSeconds, boolean zremOnDeliver) {
        this.namespace = namespace;
        this.pendingTtlSeconds = pendingTtlSeconds;
        this.sessionTtlSeconds = sessionTtlSeconds;
        this.zremOnDeliver = zremOnDeliver;
        this.cipher = AtRestCipher.fromEnv("stls-core/keystore");

        this.client = RedisClient.create(RedisURI.create(redisUrl));
        RedisCodec<String, byte[]> codec = RedisCodec.of(StringCodec.UTF8, ByteArrayCodec.INSTANCE);
        this.connection = client.connect(codec);
        this.commands = connection.sync();
    }

    @Override
    public void close() {
        connection.close();
        client.shutdown();
    }

    // ---- helpers --------------------------------------------------------------

    private String keyOf(String kid) {
        return PREFIX_KEY.formatted(namespace, kid);
    }

    private String pendingKey() {
        return PREFIX_PENDING.formatted(namespace);
    }

    private String ownerLockKey() {
        return PREFIX_OWNER_LOCK.formatted(namespace);
    }

    private static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private static String utf8(byte[] b) {
        return new String(b, StandardCharsets.UTF_8);
    }

    // ---- ArqitKeyStore ----------------------------------------------------------

    @Override
    public void add(String keyId, byte[] keyBytes) {
        byte[] stored = cipher != null ? cipher.seal(keyBytes) : keyBytes;
        double now = Instant.now().toEpochMilli() / 1000.0;
        commands.set(keyOf(keyId), stored, SetArgs.Builder.ex(pendingTtlSeconds));
        commands.zadd(pendingKey(), now, utf8(keyId));
    }

    @Override
    public Optional<byte[]> get(String keyId) {
        // getex: atomic get + TTL renewal — sessionTtlSeconds is thus
        // an idle timeout (expires only if unused for that long), not
        // a fixed lifetime, the correct semantics for an active
        // cryptographic session.
        byte[] raw = commands.getex(keyOf(keyId), GetExArgs.Builder.ex(sessionTtlSeconds));
        if (raw == null) {
            return Optional.empty();
        }
        if (cipher == null) {
            return Optional.of(raw);
        }
        try {
            return Optional.of(cipher.open(raw));
        } catch (RuntimeException e) {
            return Optional.empty();
        }
    }

    @Override
    public Optional<KeyEntry> getLast() {
        // zrevrange(K,long,long) is deprecated in this Lettuce version
        // with no direct ZRange-based replacement for a plain
        // most-recent-first index scan — ascending zrange() + a local
        // reverse is equivalent and avoids it.
        List<byte[]> members = new java.util.ArrayList<>(commands.zrange(pendingKey(), 0, -1));
        java.util.Collections.reverse(members);
        for (byte[] raw : members) {
            String kid = utf8(raw);
            Optional<byte[]> data = get(kid); // getex: renews the TTL
            if (data.isEmpty()) {
                commands.zrem(pendingKey(), raw); // expired pending entry: passive cleanup
                continue;
            }
            return Optional.of(new KeyEntry(kid, data.get()));
        }
        return Optional.empty();
    }

    @Override
    public void markDelivered(String keyId) {
        commands.expire(keyOf(keyId), sessionTtlSeconds);
        if (zremOnDeliver) {
            commands.zrem(pendingKey(), utf8(keyId));
        }
    }

    @Override
    public void remove(String keyId) {
        if (!zremOnDeliver) {
            // Server-role namespace is shared across replicas — relies
            // on the idle-timeout TTL instead, see the class Javadoc.
            return;
        }
        commands.del(keyOf(keyId));
        commands.zrem(pendingKey(), utf8(keyId));
    }

    @Override
    public Set<String> startupSeenKeys() {
        try {
            List<byte[]> members = commands.zrange(pendingKey(), 0, -1);
            Set<String> seen = new LinkedHashSet<>();
            for (byte[] raw : members) {
                seen.add(utf8(raw));
            }
            return seen;
        } catch (RuntimeException e) {
            return Set.of();
        }
    }

    @Override
    public Optional<String> tryAcquireOwnerLock(String ownerId, int ttlSeconds) {
        String acquired = commands.set(ownerLockKey(), utf8(ownerId), SetArgs.Builder.nx().ex(ttlSeconds));
        if (acquired != null) {
            return Optional.empty();
        }
        byte[] current = commands.get(ownerLockKey());
        return current != null ? Optional.of(utf8(current)) : Optional.empty();
    }

    @Override
    public void renewOwnerLock(String ownerId, int ttlSeconds) {
        commands.set(ownerLockKey(), utf8(ownerId), SetArgs.Builder.xx().ex(ttlSeconds));
    }

    @Override
    public void releaseOwnerLock(String ownerId) {
        // Best-effort GET-then-DEL, not an atomic compare-and-delete —
        // same choice as the Python original: a safety net against an
        // operator/config mistake, not an adjudicated race. The lock's
        // own TTL is what guarantees it never sticks forever even if
        // this is skipped entirely (process killed, no graceful stop).
        byte[] current = commands.get(ownerLockKey());
        if (current != null && ownerId.equals(utf8(current))) {
            commands.del(ownerLockKey());
        }
    }

    @Override
    public Optional<KeyEntry> waitForNewKey(Set<String> seenKeyIds, double timeoutSeconds) {
        long deadline = System.nanoTime() + (long) (timeoutSeconds * 1_000_000_000L);

        while (System.nanoTime() < deadline) {
            List<byte[]> members = commands.zrange(pendingKey(), 0, -1);
            for (byte[] raw : members) {
                String kid = utf8(raw);
                if (seenKeyIds.contains(kid)) {
                    continue;
                }
                Optional<byte[]> data = get(kid);
                if (data.isEmpty()) {
                    commands.zrem(pendingKey(), raw); // expired while pending: passive cleanup
                    continue;
                }
                return Optional.of(new KeyEntry(kid, data.get()));
            }
            sleepQuietly(ArqitKeyStoreConstants.DEFAULT_POLL_INTERVAL_SECONDS);
        }
        return Optional.empty();
    }

    private static void sleepQuietly(double seconds) {
        try {
            Thread.sleep((long) (seconds * 1000));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}

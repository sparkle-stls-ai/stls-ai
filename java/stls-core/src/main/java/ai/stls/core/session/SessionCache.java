package ai.stls.core.session;

import ai.stls.core.crypto.StlsDirection;
import ai.stls.core.crypto.StlsTransport;

import java.util.Optional;
import java.util.concurrent.CompletableFuture;

/**
 * Port of SessionCache in python/stls-core (stls_core_session.py) and
 * node/stls-core (session.ts). Async (CompletableFuture), matching
 * Node's Promise-based interface and this package's own
 * {@code ai.stls.core.providers} — not matching Python's synchronous
 * one, since a future Redis-backed implementation here needs it too.
 */
public interface SessionCache {

    /**
     * Registers a new STLS session after a completed handshake.
     *
     * @param direction optional and additive: pass {@code null} for the
     *                   existing single-shared-key mode (used by
     *                   stls-mcp today); pass {@link StlsDirection#C2S}/
     *                   {@link StlsDirection#S2C} only for callers that
     *                   label the two ends of a session themselves —
     *                   see {@link StlsTransport}'s own Javadoc.
     */
    CompletableFuture<Void> put(String sessionId, String kid, byte[] sessionKey, StlsDirection direction);

    /** Retrieves the transport for an active session, renewing the idle TTL. */
    CompletableFuture<Optional<StlsTransport>> get(String sessionId);

    /** Explicitly removes a session. Resolves to true if it existed. */
    CompletableFuture<Boolean> remove(String sessionId);

    /** Removes expired sessions. Resolves to the number removed (no-op on a future Redis backend: native TTL). */
    CompletableFuture<Integer> purgeExpired();

    CompletableFuture<Integer> size();

    /**
     * Whether sessionId is currently tracked (not expired) — must
     * agree with {@link #get}: never {@code true} for a sessionId
     * get() would refuse to return. Unlike get(), never mutates or
     * refreshes anything — diagnostics only.
     */
    CompletableFuture<Boolean> has(String sessionId);
}

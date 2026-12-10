package ai.stls.core.session;

import ai.stls.core.crypto.StlsTransport;

import java.time.Instant;

/**
 * Port of StlsSession in python/stls-core and node/stls-core (session.ts).
 * Not consumed internally by {@link SessionCache} itself (which hands
 * back a bare {@link StlsTransport}) — kept for API parity with the
 * Python/Node side, same as there.
 */
public record StlsSession(String sessionId, String kid, StlsTransport transport, Instant createdAt, String peerIdentity) {

    public static StlsSession create(String sessionId, String kid, StlsTransport transport, String peerIdentity) {
        return new StlsSession(sessionId, kid, transport, Instant.now(), peerIdentity);
    }

    public double ageSeconds() {
        return (System.currentTimeMillis() - createdAt.toEpochMilli()) / 1000.0;
    }
}

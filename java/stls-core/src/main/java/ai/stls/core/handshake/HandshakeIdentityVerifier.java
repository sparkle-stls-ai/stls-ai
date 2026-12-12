package ai.stls.core.handshake;

import java.util.Map;

/**
 * Client-side: verifies a handshake transcript's signature(s) against a
 * long-term identity key (issue #99). Port of node/stls-core's
 * {@code HandshakeIdentityVerifier} interface (handshake-identity.ts) /
 * python/stls-core's equivalent.
 */
public interface HandshakeIdentityVerifier {

    /**
     * True only if every algorithm this verifier is configured for has
     * a matching, valid entry in {@code signatures} — a missing or
     * invalid entry for ANY configured algorithm is a failure, not a
     * partial pass. See {@link StaticPinnedKeyVerifier} for why.
     */
    boolean verify(byte[] transcript, Map<String, String> signatures);
}

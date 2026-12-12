package ai.stls.core.handshake;

import java.util.Map;

/**
 * Server-side: signs a handshake transcript with a long-term identity
 * key (issue #99). Port of node/stls-core's {@code HandshakeIdentitySigner}
 * interface (handshake-identity.ts) / python/stls-core's equivalent.
 */
public interface HandshakeIdentitySigner {

    /**
     * Returns base64-encoded signatures keyed by algorithm name, e.g.
     * {@code {"ed25519": "...", "mldsa65": "..."}}. Only algorithms this
     * signer actually holds a key for appear in the result.
     */
    Map<String, String> sign(byte[] transcript);
}

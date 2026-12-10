package ai.stls.core.providers;

import java.util.concurrent.CompletableFuture;

/**
 * Used by the handshake flow (ai.stls.core.handshake, not yet ported)
 * and the session cache (ai.stls.core.session, not yet ported) to
 * retrieve the session key associated with a key identifier.
 *
 * Port of KeySessionProvider in
 * python/stls-core/src/stls_core/providers/stls_core_providers_base.py
 * and node/stls-core/src/providers/base.ts.
 */
public interface KeySessionProvider {

    KeySessionProviderType getSessionType();

    /**
     * May complete asynchronously: on a remote provider (e.g. Arqit) it
     * waits for key negotiation to finish.
     *
     * @param hintKid optional kid the caller already knows (e.g. one a
     *                client resolved on its own side and sent along in
     *                its handshake request). Implementations that serve
     *                a single, unambiguous key (Base, PQC) ignore it.
     *                The Arqit provider (not yet ported) will use it to
     *                resolve that exact already-delivered key instead of
     *                "whichever key arrived and hasn't been claimed
     *                yet" — same reasoning as the Python/Node sidecar
     *                provider's own hint_kid/hintKid.
     */
    CompletableFuture<String> getSessionKeyIdentifier(String hintKid);

    /** Explicitly sets the kid (used for session-reuse scenarios). */
    void setSessionKeyIdentifier(String sessionKeyIdentifier);

    CompletableFuture<byte[]> getSessionKeyData(String sessionKeyIdentifier);

    /** Peer identity (IP, device id, etc.), or null. */
    String getPeerIdentity();

    /**
     * Evicts {@code sessionKeyIdentifier} from the provider once the
     * session using it ends. No-op by default (the Base and PQC
     * providers hold no such evictable state); the Arqit provider's
     * {@code KeySessionProviderArqit} overrides this to evict the kid
     * from its underlying key store — see its Javadoc for when that's
     * actually safe to do.
     */
    default void releaseSessionKeyData(String sessionKeyIdentifier) {
    }
}

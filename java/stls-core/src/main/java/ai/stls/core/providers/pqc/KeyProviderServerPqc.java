package ai.stls.core.providers.pqc;

import ai.stls.core.providers.KeyProviderServer;
import ai.stls.core.providers.KeySessionProvider;
import ai.stls.core.providers.KeySessionProviderType;

import java.util.concurrent.CompletableFuture;

/**
 * Port of KeyProviderServerPQC in python/stls-core and node/stls-core
 * (providers/pqc.ts). The SERVER side has no KEM private material of
 * its own stored here: it is generated fresh per-handshake, directly in
 * {@code ai.stls.core.handshake.HandshakePqc.performPqcHandshake()} —
 * same division of labor as the Python/Node originals.
 */
public final class KeyProviderServerPqc implements KeyProviderServer {

    private final PqcKeyStore keyStore = new PqcKeyStore();
    private KeySessionProviderPqc session;

    @Override
    public CompletableFuture<Void> start() {
        this.session = new KeySessionProviderPqc(KeySessionProviderType.SERVER, keyStore);
        return CompletableFuture.completedFuture(null);
    }

    @Override
    public KeySessionProvider createProviderSession() {
        if (session == null) {
            throw new IllegalStateException("[KeyProviderServerPqc] start() has not been called yet");
        }
        return session;
    }

    @Override
    public CompletableFuture<Void> stop() {
        return CompletableFuture.completedFuture(null);
    }
}

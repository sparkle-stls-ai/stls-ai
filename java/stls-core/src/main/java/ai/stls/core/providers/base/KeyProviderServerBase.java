package ai.stls.core.providers.base;

import ai.stls.core.providers.KeyProviderServer;
import ai.stls.core.providers.KeySessionProvider;
import ai.stls.core.providers.KeySessionProviderType;

import java.util.concurrent.CompletableFuture;

/** Port of KeyProviderServerBase in python/stls-core and node/stls-core (providers/base.ts). */
public final class KeyProviderServerBase implements KeyProviderServer {

    @Override
    public CompletableFuture<Void> start() {
        return CompletableFuture.completedFuture(null);
    }

    @Override
    public KeySessionProvider createProviderSession() {
        return new KeySessionProviderBase(KeySessionProviderType.SERVER);
    }

    @Override
    public CompletableFuture<Void> stop() {
        return CompletableFuture.completedFuture(null);
    }
}

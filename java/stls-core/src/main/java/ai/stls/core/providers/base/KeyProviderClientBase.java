package ai.stls.core.providers.base;

import ai.stls.core.providers.KeyProviderClient;
import ai.stls.core.providers.KeySessionProvider;
import ai.stls.core.providers.KeySessionProviderType;

import java.util.concurrent.CompletableFuture;

/** Port of KeyProviderClientBase in python/stls-core and node/stls-core (providers/base.ts). */
public final class KeyProviderClientBase implements KeyProviderClient {

    @Override
    public CompletableFuture<Void> start() {
        return CompletableFuture.completedFuture(null);
    }

    @Override
    public KeySessionProvider createProviderSession() {
        return new KeySessionProviderBase(KeySessionProviderType.CLIENT);
    }

    @Override
    public CompletableFuture<Void> stop() {
        return CompletableFuture.completedFuture(null);
    }
}

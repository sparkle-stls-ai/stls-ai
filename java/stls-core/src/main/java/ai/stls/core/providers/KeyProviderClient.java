package ai.stls.core.providers;

import java.util.concurrent.CompletableFuture;

/** Port of KeyProviderClient in python/stls-core and node/stls-core (providers/base.ts). */
public interface KeyProviderClient {
    CompletableFuture<Void> start();

    KeySessionProvider createProviderSession();

    CompletableFuture<Void> stop();
}

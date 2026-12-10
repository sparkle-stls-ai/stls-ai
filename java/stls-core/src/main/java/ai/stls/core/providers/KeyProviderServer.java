package ai.stls.core.providers;

import java.util.concurrent.CompletableFuture;

/** Port of KeyProviderServer in python/stls-core and node/stls-core (providers/base.ts). */
public interface KeyProviderServer {
    CompletableFuture<Void> start();

    KeySessionProvider createProviderSession();

    CompletableFuture<Void> stop();
}

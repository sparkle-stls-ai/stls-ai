package ai.stls.core.providers;

import java.util.concurrent.CompletableFuture;

import static ai.stls.core.StlsCoreConstants.ENV_KEY_PROVIDER_NAME;

/**
 * Creates, starts, and returns a ready {@link KeySessionProvider} in one
 * call. Port of python/stls-core's
 * stls_core_providers_factory.py and node/stls-core's providers/factory.ts
 * ({@code KeySessionProviderFactory}).
 *
 * Simpler than Python's by construction, not just by omission: Python's
 * {@code get_session_provider()} has to resolve a possibly-async
 * {@code start()} with its own {@code asyncio.run()} internally, which
 * only works from sync top-level code (never from inside an already
 * running event loop — a real, documented pitfall there). Java has no
 * such restriction: {@code start()} already returns a
 * {@code CompletableFuture}, so this just chains onto it directly.
 */
public final class KeySessionProviderFactory {

    private KeySessionProviderFactory() {
    }

    /**
     * @throws IllegalStateException if no provider name is resolved
     *   (neither {@code options.name()} nor {@code KEY_PROVIDER_NAME} is
     *   set), wrapped in the returned future rather than thrown directly.
     */
    public static CompletableFuture<KeySessionProvider> getSessionProvider(GetSessionProviderOptions options) {
        String rawName = options.name() != null ? options.name() : System.getenv(ENV_KEY_PROVIDER_NAME);
        if (rawName == null || rawName.trim().isEmpty()) {
            return CompletableFuture.failedFuture(new IllegalStateException(
                    "KeySessionProviderFactory: " + ENV_KEY_PROVIDER_NAME + " is not set. " +
                            "Set the environment variable or pass options.name() explicitly."));
        }

        KeyProvider keyProvider;
        try {
            keyProvider = KeyProviderFactory.getProvider(rawName);
        } catch (RuntimeException e) {
            return CompletableFuture.failedFuture(e);
        }

        String host = options.host() != null ? options.host() : "";
        int port = options.port() != null ? options.port() : 0;

        if (options.sessionType() == KeySessionProviderType.SERVER) {
            KeyProviderServer server = keyProvider.createProviderServer(port, null);
            return server.start().thenApply(v -> server.createProviderSession());
        }

        KeyProviderClient client = keyProvider.createProviderClient(host, port, null);
        return client.start().thenApply(v -> client.createProviderSession());
    }
}

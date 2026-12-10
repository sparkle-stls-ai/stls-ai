package ai.stls.core.providers.arqit;

/**
 * Thrown by {@link KeySessionProviderArqit} when no (matching) key
 * becomes available from Arqit peering within the wait timeout. Port
 * of the plain {@code TimeoutError} raised in the same spot by
 * python/stls-core's {@code KeySessionProviderArqitPy}. Surfaces to
 * callers of the {@code CompletableFuture}-returning methods wrapped
 * in a {@code CompletionException}, same as every other failure in
 * this port's async interfaces.
 */
public final class ArqitKeyTimeoutException extends RuntimeException {

    public ArqitKeyTimeoutException(String message) {
        super(message);
    }
}

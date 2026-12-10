package ai.stls.core.httpretry;

import java.lang.System.Logger.Level;
import java.net.http.HttpResponse;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.Executor;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import java.util.function.Supplier;

import static ai.stls.core.StlsCoreConstants.ENV_HTTP_RETRY_ATTEMPTS;
import static ai.stls.core.StlsCoreConstants.ENV_HTTP_RETRY_BACKOFF_SECONDS;

/**
 * Shared retry policy for stls-core's {@code java.net.http.HttpClient}-based
 * calls — today, the client-side STLS handshake ({@link
 * ai.stls.core.handshake.ClientHandshake}), for both base/arqit and PQC.
 *
 * Port of python/stls-core/src/stls_core/stls_core_http_retry.py and
 * node/stls-core/src/http-retry.ts — same env vars, same transient-failure
 * definition: a thrown connection error, or an HTTP 502/503/504 response —
 * the signature of a target still cold-starting (e.g. a Cloud Run instance
 * scaled to zero). Never retries a 4xx or any other 5xx — those aren't
 * "come back in a second" errors.
 */
public final class HttpRetry {

    private static final System.Logger LOGGER = System.getLogger(HttpRetry.class.getName());
    private static final Set<Integer> RETRYABLE_STATUS_CODES = Set.of(502, 503, 504);

    /** Extra attempts after the first one. 0 disables retrying entirely. */
    public static final int HTTP_RETRY_ATTEMPTS = envPositiveInt(ENV_HTTP_RETRY_ATTEMPTS, 2);
    /** Linear backoff unit: the Nth retry waits N * this many seconds. */
    public static final double HTTP_RETRY_BACKOFF_SECONDS = envPositiveDouble(ENV_HTTP_RETRY_BACKOFF_SECONDS, 1.0);

    private HttpRetry() {
    }

    /**
     * Calls {@code sendFn.get()} — one full HTTP attempt, e.g.
     * {@code () -> httpClient.sendAsync(request, BodyHandlers.ofString())}
     * — and retries it on a transient failure: a failed future (connection
     * failure) or a 502/503/504 response.
     *
     * Completes with the final {@code HttpResponse}, whatever its status —
     * never fails for a non-2xx response itself, so a caller that needs to
     * branch on a specific status (e.g. 401) keeps full control.
     */
    public static CompletableFuture<HttpResponse<String>> sendWithRetry(
            Supplier<CompletableFuture<HttpResponse<String>>> sendFn, String operation) {
        return sendWithRetry(sendFn, operation, HTTP_RETRY_ATTEMPTS, HTTP_RETRY_BACKOFF_SECONDS);
    }

    public static CompletableFuture<HttpResponse<String>> sendWithRetry(
            Supplier<CompletableFuture<HttpResponse<String>>> sendFn,
            String operation,
            int attempts,
            double backoffSeconds) {
        return attempt(sendFn, operation, attempts, backoffSeconds, 0);
    }

    private static CompletableFuture<HttpResponse<String>> attempt(
            Supplier<CompletableFuture<HttpResponse<String>>> sendFn,
            String operation,
            int attempts,
            double backoffSeconds,
            int attemptIndex) {

        CompletableFuture<HttpResponse<String>> sent;
        try {
            sent = sendFn.get();
        } catch (RuntimeException e) {
            sent = CompletableFuture.failedFuture(e);
        }

        return sent.handle((response, error) -> {
                    if (error != null) {
                        Throwable cause = unwrap(error);
                        if (attemptIndex >= attempts) {
                            return CompletableFuture.<HttpResponse<String>>failedFuture(cause);
                        }
                        double delay = backoffSeconds * (attemptIndex + 1);
                        LOGGER.log(Level.WARNING, "{0}: transient connect failure ({1}), retry {2}/{3} in {4}s",
                                operation, cause.getMessage(), attemptIndex + 1, attempts, String.format("%.1f", delay));
                        return delayThenRetry(sendFn, operation, attempts, backoffSeconds, attemptIndex, delay);
                    }
                    if (!RETRYABLE_STATUS_CODES.contains(response.statusCode()) || attemptIndex >= attempts) {
                        return CompletableFuture.completedFuture(response);
                    }
                    double delay = backoffSeconds * (attemptIndex + 1);
                    LOGGER.log(Level.WARNING, "{0}: transient status {1}, retry {2}/{3} in {4}s",
                            operation, response.statusCode(), attemptIndex + 1, attempts, String.format("%.1f", delay));
                    return delayThenRetry(sendFn, operation, attempts, backoffSeconds, attemptIndex, delay);
                })
                .thenCompose(Function.identity());
    }

    private static CompletableFuture<HttpResponse<String>> delayThenRetry(
            Supplier<CompletableFuture<HttpResponse<String>>> sendFn,
            String operation,
            int attempts,
            double backoffSeconds,
            int attemptIndex,
            double delaySeconds) {
        long delayMillis = Math.max(0, (long) (delaySeconds * 1000));
        Executor delayedExecutor = CompletableFuture.delayedExecutor(delayMillis, TimeUnit.MILLISECONDS);
        return CompletableFuture
                .supplyAsync(() -> attempt(sendFn, operation, attempts, backoffSeconds, attemptIndex + 1), delayedExecutor)
                .thenCompose(Function.identity());
    }

    private static Throwable unwrap(Throwable t) {
        return t instanceof CompletionException && t.getCause() != null ? t.getCause() : t;
    }

    private static int envPositiveInt(String name, int def) {
        String raw = System.getenv(name);
        if (raw == null || raw.trim().isEmpty()) {
            return def;
        }
        try {
            int value = Integer.parseInt(raw.trim());
            if (value < 0) {
                throw new NumberFormatException("negative");
            }
            return value;
        } catch (NumberFormatException e) {
            LOGGER.log(Level.WARNING, "Invalid {0}={1} (expected a non-negative integer) — using {2}", name, raw, def);
            return def;
        }
    }

    private static double envPositiveDouble(String name, double def) {
        String raw = System.getenv(name);
        if (raw == null || raw.trim().isEmpty()) {
            return def;
        }
        try {
            double value = Double.parseDouble(raw.trim());
            if (!(value > 0)) {
                throw new NumberFormatException("non-positive");
            }
            return value;
        } catch (NumberFormatException e) {
            LOGGER.log(Level.WARNING, "Invalid {0}={1} (expected a positive number of seconds) — using {2}", name, raw, def);
            return def;
        }
    }
}

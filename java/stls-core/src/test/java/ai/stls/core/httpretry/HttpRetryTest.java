package ai.stls.core.httpretry;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.http.HttpResponse;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Java mirror of node/stls-core/tests/http-retry.smoke.ts and
 * python/stls-core's stls_core_http_retry.py test coverage: retries a
 * thrown connection error or a 502/503/504 response, gives up after the
 * configured number of attempts, and never retries a 4xx or any other
 * 5xx. Uses tiny backoff seconds so the tests stay fast.
 */
class HttpRetryTest {

    @Test
    void retriesConnectionFailureThenSucceeds() {
        AtomicInteger calls = new AtomicInteger();
        CompletableFuture<HttpResponse<String>> result = HttpRetry.sendWithRetry(
                () -> {
                    if (calls.getAndIncrement() == 0) {
                        return CompletableFuture.failedFuture(new IOException("connection refused"));
                    }
                    return CompletableFuture.completedFuture(new FakeHttpResponse(200, "ok"));
                },
                "test", 2, 0.01);

        assertEquals("ok", result.join().body());
        assertEquals(2, calls.get());
    }

    @Test
    void retriesRetryableStatusThenSucceeds() {
        AtomicInteger calls = new AtomicInteger();
        CompletableFuture<HttpResponse<String>> result = HttpRetry.sendWithRetry(
                () -> {
                    int n = calls.getAndIncrement();
                    return CompletableFuture.completedFuture(new FakeHttpResponse(n < 2 ? 503 : 200, "body-" + n));
                },
                "test", 2, 0.01);

        assertEquals(200, result.join().statusCode());
        assertEquals(3, calls.get());
    }

    @Test
    void givesUpAfterConfiguredAttempts() {
        AtomicInteger calls = new AtomicInteger();
        CompletableFuture<HttpResponse<String>> result = HttpRetry.sendWithRetry(
                () -> {
                    calls.incrementAndGet();
                    return CompletableFuture.failedFuture(new IOException("still down"));
                },
                "test", 2, 0.01);

        CompletionException e = assertThrows(CompletionException.class, result::join);
        assertEquals(IOException.class, e.getCause().getClass());
        assertEquals(3, calls.get()); // 1 initial + 2 retries
    }

    @Test
    void neverRetries4xx() {
        AtomicInteger calls = new AtomicInteger();
        CompletableFuture<HttpResponse<String>> result = HttpRetry.sendWithRetry(
                () -> {
                    calls.incrementAndGet();
                    return CompletableFuture.completedFuture(new FakeHttpResponse(404, "not found"));
                },
                "test", 2, 0.01);

        assertEquals(404, result.join().statusCode());
        assertEquals(1, calls.get());
    }

    @Test
    void neverRetriesNonRetryable5xx() {
        AtomicInteger calls = new AtomicInteger();
        CompletableFuture<HttpResponse<String>> result = HttpRetry.sendWithRetry(
                () -> {
                    calls.incrementAndGet();
                    return CompletableFuture.completedFuture(new FakeHttpResponse(500, "boom"));
                },
                "test", 2, 0.01);

        assertEquals(500, result.join().statusCode());
        assertEquals(1, calls.get());
    }

    @Test
    void zeroAttemptsDisablesRetryingEntirely() {
        AtomicInteger calls = new AtomicInteger();
        CompletableFuture<HttpResponse<String>> result = HttpRetry.sendWithRetry(
                () -> {
                    calls.incrementAndGet();
                    return CompletableFuture.completedFuture(new FakeHttpResponse(503, "boom"));
                },
                "test", 0, 0.01);

        assertEquals(503, result.join().statusCode());
        assertEquals(1, calls.get());
    }
}

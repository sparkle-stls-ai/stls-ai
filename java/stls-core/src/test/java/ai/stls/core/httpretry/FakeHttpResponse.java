package ai.stls.core.httpretry;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Optional;

/**
 * Minimal {@code HttpResponse<String>} stand-in for unit-testing
 * {@link HttpRetry} without a real HTTP connection — only
 * {@link #statusCode()} and {@link #body()} are meaningful; every other
 * method is unused by {@link HttpRetry} and throws if ever called.
 */
final class FakeHttpResponse implements HttpResponse<String> {

    private final int statusCode;
    private final String body;

    FakeHttpResponse(int statusCode, String body) {
        this.statusCode = statusCode;
        this.body = body;
    }

    @Override
    public int statusCode() {
        return statusCode;
    }

    @Override
    public String body() {
        return body;
    }

    @Override
    public HttpRequest request() {
        throw new UnsupportedOperationException();
    }

    @Override
    public Optional<HttpResponse<String>> previousResponse() {
        return Optional.empty();
    }

    @Override
    public HttpHeaders headers() {
        throw new UnsupportedOperationException();
    }

    @Override
    public Optional<javax.net.ssl.SSLSession> sslSession() {
        return Optional.empty();
    }

    @Override
    public URI uri() {
        throw new UnsupportedOperationException();
    }

    @Override
    public HttpClient.Version version() {
        throw new UnsupportedOperationException();
    }
}

package ai.stls.core.auth;

/**
 * Minimal adapter that any HTTP framework (Spring MVC, WebFlux, a raw
 * {@code HttpServletRequest}, ...) can implement to use
 * {@link ApiKeyManager#validateRequest}. Port of the TS
 * {@code RequestLike} interface (auth/manager.ts).
 */
public interface RequestLike {

    /** Returns the header value, or {@code null} if absent. Case-insensitive, as HTTP headers are. */
    String header(String name);

    /** Returns the query parameter value, or {@code null} if absent. */
    String queryParam(String name);

    String path();

    /** May return {@code null} if the framework doesn't expose it directly. */
    default String remoteAddr() {
        return null;
    }
}

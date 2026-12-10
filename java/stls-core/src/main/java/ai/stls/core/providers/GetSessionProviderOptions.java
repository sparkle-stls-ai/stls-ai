package ai.stls.core.providers;

/**
 * Options for {@link KeySessionProviderFactory#getSessionProvider}. Port
 * of the {@code GetSessionProviderOptions} interface in node/stls-core's
 * providers/factory.ts (and the keyword arguments of python/stls-core's
 * {@code get_session_provider()}).
 *
 * Only {@code sessionType} is required; build with
 * {@link #of(KeySessionProviderType)} and the {@code with*} methods.
 *
 * {@code host}/{@code port} are kept for interface parity with
 * Python/Node — ignored by every provider implemented here so far
 * (base/pqc both resolve their own session with no network endpoint of
 * their own).
 */
public record GetSessionProviderOptions(
        KeySessionProviderType sessionType,
        /** Provider name override. If null, reads {@code KEY_PROVIDER_NAME} from the environment. */
        String name,
        String host,
        Integer port) {

    public static GetSessionProviderOptions of(KeySessionProviderType sessionType) {
        return new GetSessionProviderOptions(sessionType, null, null, null);
    }

    public GetSessionProviderOptions withName(String name) {
        return new GetSessionProviderOptions(sessionType, name, host, port);
    }

    public GetSessionProviderOptions withHost(String host) {
        return new GetSessionProviderOptions(sessionType, name, host, port);
    }

    public GetSessionProviderOptions withPort(int port) {
        return new GetSessionProviderOptions(sessionType, name, host, port);
    }
}

package ai.stls.core.auth;

import static ai.stls.core.auth.AuthConstants.DEFAULT_REFRESH_INTERVAL_SECONDS;

/**
 * Options for {@link BackgroundRefresher}. Port of the TS
 * {@code BackgroundRefresherOptions} interface (auth/manager.ts).
 */
public record BackgroundRefresherOptions(Long interval, Boolean distributed, String namespace) {

    public static BackgroundRefresherOptions of() {
        return new BackgroundRefresherOptions((long) DEFAULT_REFRESH_INTERVAL_SECONDS, true, "stls");
    }

    public BackgroundRefresherOptions withInterval(long interval) {
        return new BackgroundRefresherOptions(interval, distributed, namespace);
    }

    public BackgroundRefresherOptions withDistributed(boolean distributed) {
        return new BackgroundRefresherOptions(interval, distributed, namespace);
    }

    public BackgroundRefresherOptions withNamespace(String namespace) {
        return new BackgroundRefresherOptions(interval, distributed, namespace);
    }
}

package ai.stls.core.providers.arqit;

/**
 * Defaults for {@link ArqitKeyStoreFactory}/{@link RedisArqitKeyStore}.
 * Port of the inline {@code os.getenv(...)} defaults in
 * python/stls-core's {@code stls_core_providers_keystore.py} — not
 * centralized in {@code StlsCoreConstants} there either (env var
 * *names* for this module are inline string literals in that file too,
 * unlike e.g. the {@code auth} package's env vars), so this port
 * follows the same choice.
 */
final class ArqitKeyStoreConstants {

    private ArqitKeyStoreConstants() {
    }

    static final String ENV_KEY_STORE_BACKEND = "KEY_STORE_BACKEND";
    static final String ENV_KEY_STORE_REDIS_URL = "KEY_STORE_REDIS_URL";
    static final String ENV_KEY_STORE_REDIS_NAMESPACE = "KEY_STORE_REDIS_NAMESPACE";
    static final String ENV_KEY_STORE_PENDING_TTL = "KEY_STORE_PENDING_TTL";
    static final String ENV_KEY_STORE_SESSION_TTL = "KEY_STORE_SESSION_TTL";
    static final String ENV_KEY_STORE_POLL_INTERVAL = "KEY_STORE_POLL_INTERVAL";
    static final String ENV_ARQIT_PY_OWNER_LOCK_TTL = "ARQIT_PY_OWNER_LOCK_TTL";

    static final String DEFAULT_REDIS_URL = "redis://localhost:6379";
    static final String DEFAULT_NAMESPACE = "default";
    static final int DEFAULT_PENDING_TTL_SECONDS = 300;
    static final int DEFAULT_SESSION_TTL_SECONDS = 3600;
    static final double DEFAULT_POLL_INTERVAL_SECONDS = 0.3;
    static final int DEFAULT_OWNER_LOCK_TTL_SECONDS = 60;
    static final double DEFAULT_WAIT_TIMEOUT_SECONDS = 30.0;
}

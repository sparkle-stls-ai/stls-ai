package ai.stls.core.auth;

/**
 * Shared constants for the auth package. Port of the module-level
 * constants in python/stls-core's stls_core_auth_models.py and
 * node/stls-core's auth/models.ts.
 *
 * {@code REDIS_KEY_PREFIX}/{@code REDIS_REVOKED_SET}/{@code REDIS_INDEX_SET}
 * are informational only here, same as in Python/Node: they describe the
 * layout under the default namespace ({@code "stls"}), but
 * {@link RedisKeyCache} always computes its actual keys dynamically from
 * its own (possibly different) namespace — these three are not read by
 * it.
 */
public final class AuthConstants {

    private AuthConstants() {
    }

    public static final int DEFAULT_KEY_TTL_SECONDS = 3600;
    public static final int DEFAULT_REFRESH_INTERVAL_SECONDS = 300;

    public static final String REDIS_KEY_PREFIX = "stls:key:";
    public static final String REDIS_REVOKED_SET = "stls:revoked";
    public static final String REDIS_INDEX_SET = "stls:keys:index";
}

package ai.stls.core;

import java.nio.charset.StandardCharsets;

/**
 * Shared constants, a 1:1 port of
 * python/stls-core/src/stls_core/stls_core_constants.py and
 * node/stls-core/src/constants.ts.
 *
 * Any change to the values below must stay in sync with the Python and
 * Node.js counterparts — these are STLS wire-format literals, not local
 * implementation details.
 *
 * Deliberately omitted (Node-sidecar-only, not applicable here): the
 * ENV_ARQIT_PY_* vars that point Node at the Python arqit_py sidecar
 * process. Java talks to Arqit natively through the Arqit SKA-Platform™
 * Java/Kotlin SDK (see ai.stls.core.providers.arqit, not yet ported) —
 * its own configuration surface still needs to be defined when that
 * provider is implemented.
 */
public final class StlsCoreConstants {

    private StlsCoreConstants() {
    }

    public static final String STLS_VERSION = "1.0";

    // HTTP headers
    public static final String HEADER_SESSION_ID = "X-STLS-Session-ID";
    public static final String HEADER_KID = "X-STLS-Kid";
    public static final String HEADER_API_KEY = "X-API-Key";
    public static final String HEADER_AUTHORIZATION = "Authorization";
    public static final String HEADER_USER_ID = "X-STLS-User-Id";
    public static final String HEADER_PROFILE = "X-STLS-Profile";

    // Encrypted envelope fields (StlsTransport.encrypt() -> JSON)
    public static final String ENVELOPE_VERSION = "version";
    public static final String ENVELOPE_SESSION_ID = "session_id";
    public static final String ENVELOPE_IV = "iv";
    public static final String ENVELOPE_CIPHERTEXT = "ciphertext";
    public static final String ENVELOPE_TAG = "tag";
    public static final String ENVELOPE_MAC = "mac";

    // HKDF domain separators (expand-only, PRK = session_key)
    // Direction-less labels: legacy mode (single shared key pair, default).
    public static final byte[] HKDF_INFO_AES = "stls-aes-256-gcm".getBytes(StandardCharsets.UTF_8);
    public static final byte[] HKDF_INFO_HMAC = "stls-hmac-sha256".getBytes(StandardCharsets.UTF_8);
    // Direction labels: used only when StlsTransport is given a direction.
    public static final byte[] HKDF_INFO_AES_C2S = "stls-aes-256-gcm-c2s".getBytes(StandardCharsets.UTF_8);
    public static final byte[] HKDF_INFO_AES_S2C = "stls-aes-256-gcm-s2c".getBytes(StandardCharsets.UTF_8);
    public static final byte[] HKDF_INFO_HMAC_C2S = "stls-hmac-sha256-c2s".getBytes(StandardCharsets.UTF_8);
    public static final byte[] HKDF_INFO_HMAC_S2C = "stls-hmac-sha256-s2c".getBytes(StandardCharsets.UTF_8);
    // Dedicated handshake proof key (see issue #36) — never the raw session_key
    // directly, and never shared with the AES/HMAC transport keys. Shared by
    // the standard and PQC handshake flows.
    public static final byte[] HKDF_INFO_PROOF = "stls-proof-sha256".getBytes(StandardCharsets.UTF_8);

    // Environment variables
    public static final String ENV_KEY_PROVIDER_NAME = "KEY_PROVIDER_NAME";
    public static final String ENV_KEY_SESSION_PORT = "KEY_SESSION_PORT";
    public static final String ENV_AUTH_LOADER_BACKEND = "AUTH_LOADER_BACKEND";
    public static final String ENV_AUTH_KEYS_FILE = "AUTH_KEYS_FILE";
    public static final String ENV_AUTH_PG_DSN = "AUTH_PG_DSN";
    public static final String ENV_AUTH_KEY_TTL = "AUTH_KEY_TTL";
    public static final String ENV_AUTH_REFRESH_INTERVAL = "AUTH_REFRESH_INTERVAL";
    public static final String ENV_HTTP_RETRY_ATTEMPTS = "STLS_HTTP_RETRY_ATTEMPTS";
    public static final String ENV_HTTP_RETRY_BACKOFF_SECONDS = "STLS_HTTP_RETRY_BACKOFF_SECONDS";
    public static final String ENV_CORE_ATREST_KEY = "STLS_CORE_ATREST_KEY";

    // STLS handshake endpoints
    public static final String HANDSHAKE_PATH = "/stls/handshake";
    public static final String HANDSHAKE_PQC_PATH = "/stls/pqc/handshake";
}

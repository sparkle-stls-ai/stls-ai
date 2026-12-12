package ai.stls.core;

import java.nio.charset.StandardCharsets;
import java.util.List;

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

    /**
     * Protocol version 2.0 (issues #99/#100/#106): a PQC handshake
     * negotiated at this version or above carries a long-term identity
     * signature over its transcript (see
     * ai.stls.core.handshake.HandshakeIdentity). Anti-replay (issue
     * #100) tracks the envelope's existing IV instead of adding a
     * sequence-number field, so it needs no wire-format change and
     * applies the same way regardless of the negotiated version (see
     * ai.stls.core.antireplay.AntiReplayWindow). A session negotiated
     * at "1.0" simply skips the identity signature — so an old
     * client/server on either side of a rolling deploy keeps working
     * unchanged.
     */
    public static final String STLS_VERSION_2_0 = "2.0";

    /** Highest first is NOT the order here — negotiation iterates from the end. Port of node/stls-core's SUPPORTED_PROTOCOL_VERSIONS. */
    public static final List<String> SUPPORTED_PROTOCOL_VERSIONS = List.of(STLS_VERSION, STLS_VERSION_2_0);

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

    // Handshake long-term identity (issue #99) & version negotiation (#106)
    public static final String ENV_HANDSHAKE_IDENTITY_REQUIRED = "STLS_HANDSHAKE_IDENTITY_REQUIRED";
    public static final String ENV_HANDSHAKE_SIGNING_KEY_ED25519 = "STLS_HANDSHAKE_IDENTITY_SIGNING_KEY_ED25519";
    public static final String ENV_HANDSHAKE_SIGNING_KEY_MLDSA = "STLS_HANDSHAKE_IDENTITY_SIGNING_KEY_MLDSA";
    public static final String ENV_HANDSHAKE_TRUSTED_KEY_ED25519 = "STLS_HANDSHAKE_IDENTITY_TRUSTED_KEY_ED25519";
    public static final String ENV_HANDSHAKE_TRUSTED_KEY_MLDSA = "STLS_HANDSHAKE_IDENTITY_TRUSTED_KEY_MLDSA";

    // Anti-replay window (issue #100)
    public static final String ENV_ANTI_REPLAY_BACKEND = "STLS_ANTI_REPLAY_BACKEND";
    public static final String ENV_ANTI_REPLAY_WINDOW_SECONDS = "STLS_ANTI_REPLAY_WINDOW_SECONDS";
    public static final String ENV_ANTI_REPLAY_REDIS_URL = "STLS_ANTI_REPLAY_REDIS_URL";
    public static final String ENV_ANTI_REPLAY_REDIS_NAMESPACE = "STLS_ANTI_REPLAY_REDIS_NAMESPACE";
    public static final String ENV_ANTI_REPLAY_CACHE_MAX = "STLS_ANTI_REPLAY_CACHE_MAX";

    // STLS handshake endpoints
    public static final String HANDSHAKE_PATH = "/stls/handshake";
    public static final String HANDSHAKE_PQC_PATH = "/stls/pqc/handshake";
}

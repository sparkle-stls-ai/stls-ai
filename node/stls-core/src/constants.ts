/**
 * constants.ts
 * ------------
 * Shared constants, a 1:1 port of python/stls-core/src/stls_core/stls_core_constants.py.
 *
 * Any change to the values below must stay in sync with the Python
 * counterpart — these are STLS wire-format literals, not local
 * implementation details.
 */

// STLS protocol version, included in every encrypted envelope.
export const STLS_VERSION = "1.0";

/**
 * Protocol version 2.0 (issues #99/#100/#106): a PQC handshake
 * negotiated at this version or above carries a long-term identity
 * signature over its transcript (see handshake-identity.ts).
 * Anti-replay (issue #100) tracks the envelope's existing IV instead
 * of adding a sequence-number field, so it needs no wire-format change
 * and applies the same way regardless of the negotiated version (see
 * anti-replay.ts). A session negotiated at "1.0" simply skips the
 * identity signature — so an old client/server on either side of a
 * rolling deploy keeps working unchanged.
 */
export const STLS_VERSION_2_0 = "2.0";

/**
 * All protocol versions this build of stls-core can speak, highest-
 * capability last. generatePqcHandshakeRequest() offers this list;
 * performPqcHandshake() negotiates the highest version BOTH sides
 * declare support for (fails closed — PQCHandshakeError — if there is
 * no overlap at all).
 */
export const SUPPORTED_PROTOCOL_VERSIONS: readonly string[] = [STLS_VERSION, STLS_VERSION_2_0];

// HTTP headers
export const HEADER_SESSION_ID = "X-STLS-Session-ID";
export const HEADER_KID = "X-STLS-Kid";
export const HEADER_API_KEY = "X-API-Key";
export const HEADER_AUTHORIZATION = "Authorization";
export const HEADER_USER_ID = "X-STLS-User-Id";
export const HEADER_PROFILE = "X-STLS-Profile";

// Encrypted envelope fields (StlsTransport.encrypt() -> JSON)
export const ENVELOPE_VERSION = "version";
export const ENVELOPE_SESSION_ID = "session_id";
export const ENVELOPE_IV = "iv";
export const ENVELOPE_CIPHERTEXT = "ciphertext";
export const ENVELOPE_TAG = "tag";
export const ENVELOPE_MAC = "mac";

// HKDF domain separators (expand-only, PRK = session_key)
// Direction-less labels: legacy mode (single shared key pair, default).
export const HKDF_INFO_AES = Buffer.from("stls-aes-256-gcm", "utf-8");
export const HKDF_INFO_HMAC = Buffer.from("stls-hmac-sha256", "utf-8");
// Direction labels: used only when StlsTransport is given a `direction`.
export const HKDF_INFO_AES_C2S = Buffer.from("stls-aes-256-gcm-c2s", "utf-8");
export const HKDF_INFO_AES_S2C = Buffer.from("stls-aes-256-gcm-s2c", "utf-8");
export const HKDF_INFO_HMAC_C2S = Buffer.from("stls-hmac-sha256-c2s", "utf-8");
export const HKDF_INFO_HMAC_S2C = Buffer.from("stls-hmac-sha256-s2c", "utf-8");
// Dedicated handshake proof key (see issue #36) — never the raw session_key
// directly, and never shared with the AES/HMAC transport keys. Shared by
// the standard and PQC handshake flows.
export const HKDF_INFO_PROOF = Buffer.from("stls-proof-sha256", "utf-8");

// Environment variables
export const ENV_KEY_PROVIDER_NAME = "KEY_PROVIDER_NAME";
export const ENV_KEY_SESSION_PORT = "KEY_SESSION_PORT";
export const ENV_ARQIT_PY_CLIENT_CONFIG = "ARQIT_PY_CLIENT_CONFIG";
export const ENV_ARQIT_PY_SERVER_CONFIG = "ARQIT_PY_SERVER_CONFIG";
export const ENV_ARQIT_PY_TRANSPORT = "ARQIT_PY_TRANSPORT";
export const ENV_AUTH_LOADER_BACKEND = "AUTH_LOADER_BACKEND";
export const ENV_AUTH_KEYS_FILE = "AUTH_KEYS_FILE";
export const ENV_AUTH_PG_DSN = "AUTH_PG_DSN";
export const ENV_AUTH_KEY_TTL = "AUTH_KEY_TTL";
export const ENV_AUTH_REFRESH_INTERVAL = "AUTH_REFRESH_INTERVAL";

// Long-term handshake identity (issue #99) — see handshake-identity.ts.
export const ENV_HANDSHAKE_IDENTITY_REQUIRED = "STLS_HANDSHAKE_IDENTITY_REQUIRED";
export const ENV_HANDSHAKE_SIGNING_KEY_ED25519 = "STLS_HANDSHAKE_IDENTITY_SIGNING_KEY_ED25519";
export const ENV_HANDSHAKE_SIGNING_KEY_MLDSA = "STLS_HANDSHAKE_IDENTITY_SIGNING_KEY_MLDSA";
export const ENV_HANDSHAKE_TRUSTED_KEY_ED25519 = "STLS_HANDSHAKE_IDENTITY_TRUSTED_KEY_ED25519";
export const ENV_HANDSHAKE_TRUSTED_KEY_MLDSA = "STLS_HANDSHAKE_IDENTITY_TRUSTED_KEY_MLDSA";

// Anti-replay (issue #100) — see anti-replay.ts.
export const ENV_ANTI_REPLAY_BACKEND = "STLS_ANTI_REPLAY_BACKEND";
export const ENV_ANTI_REPLAY_WINDOW_SECONDS = "STLS_ANTI_REPLAY_WINDOW_SECONDS";

// STLS handshake endpoints
export const HANDSHAKE_PATH = "/stls/handshake";
export const HANDSHAKE_PQC_PATH = "/stls/pqc/handshake";

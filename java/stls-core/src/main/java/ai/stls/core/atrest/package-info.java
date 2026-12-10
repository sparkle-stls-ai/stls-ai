/**
 * Opt-in encryption-at-rest for session/key material persisted outside
 * the process ({@link ai.stls.core.atrest.AtRestCipher}, AES-256-GCM
 * under a key derived from a locally-held wrapping key — see issue
 * #20).
 *
 * Port of:
 * - python/stls-core/src/stls_core/stls_core_atrest.py
 * - node/stls-core/src/atrest.ts
 *
 * Same env var preserved: {@code STLS_CORE_ATREST_KEY} (base64, 32
 * bytes). Unset means every caller that checks it falls back to
 * plaintext storage with a warning, same as Python/Node.
 */
package ai.stls.core.atrest;

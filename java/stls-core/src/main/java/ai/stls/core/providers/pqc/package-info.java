/**
 * Not yet ported. Target: the PQC key provider — hybrid X25519 +
 * ML-KEM-768 (NIST FIPS 203), no external service.
 *
 * Port from:
 * - python/stls-core/src/stls_core/stls_core_handshake_pqc.py +
 *   providers/stls_core_providers_pqc.py (liboqs-python + pyca/cryptography)
 * - node/stls-core/src/providers/pqc.ts (@noble/post-quantum + @noble/curves)
 *
 * Planned Java implementation: BouncyCastle (bcprov-jdk18on, already
 * declared in build.gradle.kts) for both X25519 and ML-KEM-768 — no
 * native library to build/ship, unlike Python's liboqs-python.
 */
package ai.stls.core.providers.pqc;

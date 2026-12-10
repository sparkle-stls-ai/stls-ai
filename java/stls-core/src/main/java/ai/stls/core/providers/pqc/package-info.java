/**
 * Hybrid X25519 + ML-KEM-768 (NIST FIPS 203) key provider — no external
 * service, derived locally on every handshake.
 *
 * Port of python/stls-core's providers/stls_core_providers_pqc.py and
 * node/stls-core's providers/pqc.ts, backed by BouncyCastle
 * ({@code org.bouncycastle.crypto.params.MLKEM*}) in place of
 * liboqs-python / @noble/post-quantum. See
 * {@link ai.stls.core.providers.pqc.PqcCrypto}'s class Javadoc for the
 * one deliberate API difference (the ML-KEM private key is kept as a
 * live BouncyCastle object here, not raw bytes).
 */
package ai.stls.core.providers.pqc;

/**
 * Key provider abstraction: {@link ai.stls.core.providers.KeyProvider},
 * {@link ai.stls.core.providers.KeyProviderClient},
 * {@link ai.stls.core.providers.KeyProviderServer} and
 * {@link ai.stls.core.providers.KeySessionProvider}, plus the
 * {@code base} implementation (ai.stls.core.providers.base — fixed key,
 * dev/test). Port of
 * python/stls-core/src/stls_core/providers/stls_core_providers_base.py
 * and node/stls-core/src/providers/base.ts.
 *
 * Not yet ported:
 * - ai.stls.core.providers.pqc — hybrid X25519 + ML-KEM-768
 * - ai.stls.core.providers.arqit — Arqit SKA-Platform™, native SDK
 * - KeyProviderFactory / KeySessionProviderFactory (selects a provider
 *   by name, e.g. {@code KEY_PROVIDER_NAME}) — target:
 *   python/stls-core's stls_core_providers_factory.py and
 *   node/stls-core's providers/factory.ts. Trivial once pqc and arqit
 *   exist; pointless before then, since it would have nothing but
 *   {@code base} to dispatch to.
 */
package ai.stls.core.providers;

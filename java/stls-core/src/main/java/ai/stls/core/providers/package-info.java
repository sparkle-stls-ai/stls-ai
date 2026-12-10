/**
 * Key provider abstraction: {@link ai.stls.core.providers.KeyProvider},
 * {@link ai.stls.core.providers.KeyProviderClient},
 * {@link ai.stls.core.providers.KeyProviderServer} and
 * {@link ai.stls.core.providers.KeySessionProvider}; the {@code base}
 * implementation (ai.stls.core.providers.base — fixed key, dev/test) and
 * the {@code pqc} implementation (ai.stls.core.providers.pqc — hybrid
 * X25519 + ML-KEM-768); and {@link ai.stls.core.providers.KeyProviderFactory}
 * / {@link ai.stls.core.providers.KeySessionProviderFactory}, which
 * select and start one of them by name (e.g. {@code KEY_PROVIDER_NAME}).
 *
 * Port of python/stls-core's stls_core_providers_base.py /
 * stls_core_providers_pqc.py / stls_core_providers_factory.py and
 * node/stls-core's providers/base.ts / providers/pqc.ts /
 * providers/factory.ts.
 *
 * Not yet ported:
 * - ai.stls.core.providers.arqit — Arqit SKA-Platform™, native SDK.
 *   {@code KeyProviderFactory.getProvider("arqit")} already recognizes
 *   the name and throws a clear "not implemented yet" error rather than
 *   the generic "unsupported provider" one, so callers get a meaningful
 *   message once this package is wired to select it.
 */
package ai.stls.core.providers;

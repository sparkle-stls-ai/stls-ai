package ai.stls.core.providers;

import ai.stls.core.providers.base.KeyProviderBase;
import ai.stls.core.providers.pqc.KeyProviderPqc;

import java.util.Locale;

/**
 * Selects a {@link KeyProvider} by name. Port of
 * python/stls-core/src/stls_core/providers/stls_core_providers_factory.py
 * and node/stls-core/src/providers/factory.ts's {@code KeyProviderFactory}
 * — the lower-level of the two factories (see
 * {@link KeySessionProviderFactory} for the one that also starts the
 * provider and hands back a ready session).
 *
 * Simpler here than in Node: Node's version has to special-case
 * {@code "arqit_py"} because it has no native Node SDK and is only
 * reachable through a Python sidecar process with a role-specific socket
 * — a concern this factory doesn't have to carry, since Java's own
 * {@code "arqit"} provider talks to the Arqit SDK natively and in-process
 * (see ai.stls.core.providers.arqit) and needs no socket/role resolution
 * at this layer. Not yet implemented, though — see below.
 */
public final class KeyProviderFactory {

    private KeyProviderFactory() {
    }

    /**
     * Returns the {@link KeyProvider} matching {@code name}
     * (case-insensitive, surrounding whitespace ignored).
     *
     * @param name "base" | "pqc" | "arqit" — "arqit" is a recognized name
     *             (unlike any other unsupported value) but throws until
     *             ai.stls.core.providers.arqit is actually implemented.
     * @throws IllegalStateException   if {@code name} is "arqit" (recognized, not implemented yet).
     * @throws IllegalArgumentException if {@code name} is anything else unsupported.
     */
    public static KeyProvider getProvider(String name) {
        String normalized = name.trim().toLowerCase(Locale.ROOT);

        if (normalized.equals("base")) {
            return new KeyProviderBase();
        }

        if (normalized.equals("pqc")) {
            return new KeyProviderPqc();
        }

        if (normalized.equals("arqit")) {
            throw new IllegalStateException(
                    "KeyProviderFactory: 'arqit' is a recognized provider name but " +
                            "ai.stls.core.providers.arqit (native Arqit SDK integration) is not " +
                            "implemented yet in java/stls-core.");
        }

        throw new IllegalArgumentException(
                "KeyProviderFactory: unsupported provider: '" + name + "'. Valid values here: 'base', 'pqc'.");
    }
}

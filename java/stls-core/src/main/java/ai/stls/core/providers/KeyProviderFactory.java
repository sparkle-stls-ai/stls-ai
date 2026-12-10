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
 * at this layer.
 *
 * "arqit" is dispatched reflectively ({@link #ARQIT_PROVIDER_CLASS}),
 * not by a direct reference to {@code ai.stls.core.providers.arqit.KeyProviderArqit}:
 * that package's provider classes only compile when the proprietary
 * Arqit SDK jars are present (see {@code arqit_sdk/} and
 * build.gradle.kts), and a direct reference here would make THIS
 * class — and therefore the whole module's single {@code compileJava}
 * task — fail to compile for anyone without them. Reflection keeps
 * this class, and the rest of java/stls-core, buildable either way.
 */
public final class KeyProviderFactory {

    private static final String ARQIT_PROVIDER_CLASS = "ai.stls.core.providers.arqit.KeyProviderArqit";

    private KeyProviderFactory() {
    }

    /**
     * Returns the {@link KeyProvider} matching {@code name}
     * (case-insensitive, surrounding whitespace ignored).
     *
     * @param name "base" | "pqc" | "arqit" — "arqit" is a recognized name
     *             (unlike any other unsupported value) but throws unless
     *             the Arqit SDK jars were present at build time (see
     *             {@link #ARQIT_PROVIDER_CLASS}'s Javadoc).
     * @throws IllegalStateException   if {@code name} is "arqit" and the Arqit SDK isn't on the classpath.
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
            try {
                return (KeyProvider) Class.forName(ARQIT_PROVIDER_CLASS).getDeclaredConstructor().newInstance();
            } catch (ClassNotFoundException e) {
                throw new IllegalStateException(
                        "KeyProviderFactory: 'arqit' is a recognized provider name, but the Arqit SDK " +
                                "wasn't on the classpath when java/stls-core was built — place its jars in " +
                                "arqit_sdk/ and rebuild (see README.md \"Arqit SDK setup\").", e);
            } catch (ReflectiveOperationException e) {
                throw new IllegalStateException(
                        "KeyProviderFactory: failed to instantiate " + ARQIT_PROVIDER_CLASS, e);
            }
        }

        throw new IllegalArgumentException(
                "KeyProviderFactory: unsupported provider: '" + name + "'. Valid values here: 'base', 'pqc'.");
    }
}

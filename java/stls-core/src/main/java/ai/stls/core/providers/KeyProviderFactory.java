package ai.stls.core.providers;

import ai.stls.core.providers.arqit.ArqitIsolatedClassLoader;
import ai.stls.core.providers.base.KeyProviderBase;
import ai.stls.core.providers.pqc.KeyProviderPqc;

import java.io.IOException;
import java.nio.file.Path;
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

    /**
     * Directory laid out exactly like {@code arqit_sdk/} (see
     * README.md "Arqit SDK setup") — the proprietary SDK's module jars
     * plus {@code _shared-deps/} and {@code _fips-deps/}, raw and
     * unmodified. Deliberately NOT read from the app's own classpath:
     * see {@link ArqitIsolatedClassLoader}'s Javadoc and issue #110 for
     * why these jars must stay off the shared runtime classpath (the
     * FIPS/{@code bcprov-jdk18on} collision, the SLF4J provider
     * ambiguity, the kotlinx-serialization Spring MVC auto-detection —
     * all three stem from putting them there, and a "base"/"pqc"-only
     * deployment that never sets this variable never pays for any of
     * it, not even the classloader's own construction).
     */
    private static final String ENV_ARQIT_SDK_JARS_DIR = "ARQIT_SDK_JARS_DIR";

    private static volatile ArqitIsolatedClassLoader arqitClassLoader;

    private KeyProviderFactory() {
    }

    /**
     * Returns the {@link KeyProvider} matching {@code name}
     * (case-insensitive, surrounding whitespace ignored).
     *
     * @param name "base" | "pqc" | "arqit" — "arqit" is a recognized name
     *             (unlike any other unsupported value) but throws unless
     *             {@value #ENV_ARQIT_SDK_JARS_DIR} points at a directory
     *             holding the proprietary Arqit SDK jars (see
     *             {@link ArqitIsolatedClassLoader}).
     * @throws IllegalStateException   if {@code name} is "arqit" and the Arqit SDK isn't available.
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
                ClassLoader loader = arqitClassLoader();
                return (KeyProvider) Class.forName(ARQIT_PROVIDER_CLASS, true, loader)
                        .getDeclaredConstructor().newInstance();
            } catch (ClassNotFoundException e) {
                throw new IllegalStateException(
                        "KeyProviderFactory: 'arqit' is a recognized provider name, but " + ARQIT_PROVIDER_CLASS
                                + " wasn't found under " + ENV_ARQIT_SDK_JARS_DIR
                                + " — see README.md \"Arqit SDK setup\".", e);
            } catch (ReflectiveOperationException e) {
                throw new IllegalStateException(
                        "KeyProviderFactory: failed to instantiate " + ARQIT_PROVIDER_CLASS, e);
            }
        }

        throw new IllegalArgumentException(
                "KeyProviderFactory: unsupported provider: '" + name + "'. Valid values here: 'base', 'pqc'.");
    }

    private static ClassLoader arqitClassLoader() {
        ArqitIsolatedClassLoader loader = arqitClassLoader;
        if (loader == null) {
            synchronized (KeyProviderFactory.class) {
                loader = arqitClassLoader;
                if (loader == null) {
                    String dir = System.getenv(ENV_ARQIT_SDK_JARS_DIR);
                    if (dir == null || dir.isBlank()) {
                        throw new IllegalStateException(
                                "KeyProviderFactory: 'arqit' is a recognized provider name, but "
                                        + ENV_ARQIT_SDK_JARS_DIR + " isn't set — point it at the directory "
                                        + "holding the proprietary Arqit SDK jars (see README.md "
                                        + "\"Arqit SDK setup\").");
                    }
                    try {
                        loader = ArqitIsolatedClassLoader.fromDirectory(
                                Path.of(dir), KeyProviderFactory.class.getClassLoader());
                    } catch (IOException e) {
                        throw new IllegalStateException(
                                "KeyProviderFactory: failed to scan " + ENV_ARQIT_SDK_JARS_DIR + "=" + dir, e);
                    }
                    arqitClassLoader = loader;
                }
            }
        }
        return loader;
    }
}

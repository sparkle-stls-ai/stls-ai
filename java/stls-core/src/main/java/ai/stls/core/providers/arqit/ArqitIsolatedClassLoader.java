package ai.stls.core.providers.arqit;

import ai.stls.core.providers.KeyProviderFactory;

import java.io.IOException;
import java.net.MalformedURLException;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

/**
 * A {@link URLClassLoader} scoped to the Arqit SDK (issue #110), built
 * fresh from the raw, unmodified jars under {@code arqit_sdk/} — no
 * byte rewriting, unlike the {@code stripArqitSdkJars} Gradle task the
 * Spring Boot samples used before this class existed (see those
 * samples' README.md for the three conflicts that task worked around,
 * and issue #110 for why the FIPS jars still couldn't just be added
 * raw to a shared classpath).
 *
 * <p>Normal parent-first delegation is overridden for exactly two
 * package prefixes — everything else keeps the default (ask the
 * parent first, fall back to this loader only if the parent doesn't
 * have it, which in practice means "every {@code uk.arqit.device.*},
 * {@code kotlin(x).*}, {@code io.ktor.*}, vendored-logging class", none
 * of which the app's own classpath carries once the Arqit jars are off
 * it — see {@link KeyProviderFactory}):
 *
 * <ul>
 *   <li>{@code org.bouncycastle.} — the FIPS BouncyCastle jars
 *       ({@code bc-fips}/{@code bcpqc-fips}/{@code bctls-fips}/
 *       {@code bcutil-fips}) share 791 exact fully-qualified class
 *       names with {@code bcprov-jdk18on:1.87} ({@code
 *       ai.stls.core.providers.pqc}'s own pinned dependency, present on
 *       the parent) — confirmed by direct byte comparison, issue #110.
 *       Both must coexist in one JVM; delegating to the parent here
 *       would silently hand Arqit's SSL context the wrong (non-FIPS)
 *       implementation instead of failing loudly.</li>
 *   <li>{@code ai.stls.core.providers.arqit.} — this package's own
 *       classes ({@code KeyProviderClientArqit}, {@code
 *       KeyProviderServerArqit}, {@code ArqitKeyNotifier}, ...)
 *       directly {@code import uk.arqit.device.*} (not reflectively —
 *       only {@code KeyProviderArqit} itself is reached reflectively,
 *       see {@link KeyProviderFactory}'s Javadoc). A class resolves the
 *       types its own bytecode references via its defining
 *       classloader (or that loader's ancestors) only, never a
 *       descendant's, so these classes must be *defined by this
 *       loader* — not the app's normal one — for those imports to
 *       resolve once the SDK jars are off the app's main classpath.
 *       {@code KeyProvider}/{@code KeyProviderClient}/{@code
 *       KeyProviderServer}/{@code KeySessionProvider} themselves live
 *       one package up ({@code ai.stls.core.providers}, not
 *       {@code ...providers.arqit}) and are deliberately NOT in this
 *       list, so they keep resolving to the parent's single copy —
 *       that identity match is what lets {@link KeyProviderFactory}
 *       safely cast an instance built by this loader back to the
 *       shared {@code KeyProvider} interface.</li>
 * </ul>
 */
public final class ArqitIsolatedClassLoader extends URLClassLoader {

    static {
        registerAsParallelCapable();
    }

    private static final String[] OWNED_PREFIXES = {
            "ai.stls.core.providers.arqit.",
            "org.bouncycastle.",
    };

    private ArqitIsolatedClassLoader(URL[] urls, ClassLoader parent) {
        super("arqit-isolated", urls, parent);
    }

    @Override
    protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
        for (String prefix : OWNED_PREFIXES) {
            if (name.startsWith(prefix)) {
                synchronized (getClassLoadingLock(name)) {
                    Class<?> owned = findLoadedClass(name);
                    if (owned == null) {
                        owned = findClass(name);
                    }
                    if (resolve) {
                        resolveClass(owned);
                    }
                    return owned;
                }
            }
        }
        return super.loadClass(name, resolve);
    }

    /**
     * Scans {@code sdkJarsDir} for every {@code *.jar}, raw, applying
     * the same two exclusions {@code java/stls-core/build.gradle.kts}'s
     * own {@code arqitSdkJars} fileTree already applies at compile
     * time: the device-registration module (out of scope, see this
     * package's {@code package-info.java}) and the archived pre-26.06
     * jars. Unlike that Gradle fileTree, the FIPS jars under {@code
     * _fips-deps/} are NOT excluded here — isolating them (not
     * stripping them out) is the whole point of this class.
     *
     * <p>Also adds {@code java/stls-core}'s own code location (wherever
     * this very class was loaded from) to the search path: {@code
     * ai.stls.core.providers.arqit.*}'s class *bytes* live there, not
     * under {@code sdkJarsDir} — see this class's own Javadoc on why
     * that package has to be redefined by this loader, not merely
     * referenced from it, for the {@code uk.arqit.device.*} imports in
     * those bytes to resolve.
     */
    public static ArqitIsolatedClassLoader fromDirectory(Path sdkJarsDir, ClassLoader parent) throws IOException {
        List<URL> urls = new ArrayList<>();
        try (Stream<Path> paths = Files.walk(sdkJarsDir)) {
            paths.filter(p -> p.getFileName().toString().endsWith(".jar"))
                    .filter(p -> !p.toString().contains("arqit-quantumcloud-registration"))
                    .filter(p -> !sdkJarsDir.relativize(p).startsWith(Path.of("26.01")))
                    .forEach(p -> urls.add(toUrl(p)));
        }
        if (urls.isEmpty()) {
            throw new IllegalStateException(
                    "[ArqitIsolatedClassLoader] no jars found under " + sdkJarsDir
                            + " — see java/stls-core/README.md \"Arqit SDK setup\".");
        }
        urls.add(ArqitIsolatedClassLoader.class.getProtectionDomain().getCodeSource().getLocation());
        return new ArqitIsolatedClassLoader(urls.toArray(new URL[0]), parent);
    }

    private static URL toUrl(Path p) {
        try {
            return p.toUri().toURL();
        } catch (MalformedURLException e) {
            throw new IllegalStateException("[ArqitIsolatedClassLoader] bad jar path: " + p, e);
        }
    }
}

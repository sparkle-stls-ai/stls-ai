package ai.stls.core.providers.arqit;

import ai.stls.core.providers.KeyProvider;
import ai.stls.core.providers.KeyProviderClient;
import ai.stls.core.providers.KeyProviderServer;

import java.nio.file.Path;
import java.util.Locale;
import java.util.Map;

/**
 * Native Java Arqit {@link KeyProvider} — talks to the real Arqit SDK
 * (uk.arqit.device.*) in-process. Selection: {@code KEY_PROVIDER_NAME=arqit}.
 * Port of python/stls-core's {@code KeyProviderArqitPy}.
 *
 * <p>Requires the proprietary Arqit SDK jars placed in {@code arqit_sdk/}
 * (see README.md "Arqit SDK setup") — without them, this class and the
 * rest of this package below it (except {@link ArqitDeviceConfig}) are
 * excluded from compilation (see build.gradle.kts), and
 * {@code ai.stls.core.providers.KeyProviderFactory} reaches this class
 * only reflectively, so the rest of the module still builds.
 */
public final class KeyProviderArqit implements KeyProvider {

    static final String ENV_ARQIT_CLIENT_CONFIG = "ARQIT_CLIENT_CONFIG";
    static final String ENV_ARQIT_SERVER_CONFIG = "ARQIT_SERVER_CONFIG";
    static final String ENV_ARQIT_TRANSPORT = "ARQIT_TRANSPORT";

    @Override
    public String getName() {
        return "arqit";
    }

    private static String transport() {
        return System.getenv().getOrDefault(ENV_ARQIT_TRANSPORT, "socket").toLowerCase(Locale.ROOT);
    }

    @Override
    public KeyProviderClient createProviderClient(String host, int port, Map<String, Object> options) {
        String configPath = optionOrEnv(options, "configPath", ENV_ARQIT_CLIENT_CONFIG);
        if (configPath == null) {
            throw new IllegalArgumentException(
                    "[KeyProviderArqit] no 'configPath' in options and " + ENV_ARQIT_CLIENT_CONFIG + " not set");
        }
        return new KeyProviderClientArqit(Path.of(configPath), transport());
    }

    @Override
    public KeyProviderServer createProviderServer(int port, Map<String, Object> options) {
        String configPath = optionOrEnv(options, "configPath", ENV_ARQIT_SERVER_CONFIG);
        if (configPath == null) {
            throw new IllegalArgumentException(
                    "[KeyProviderArqit] no 'configPath' in options and " + ENV_ARQIT_SERVER_CONFIG + " not set");
        }
        return new KeyProviderServerArqit(Path.of(configPath), transport());
    }

    private static String optionOrEnv(Map<String, Object> options, String optionKey, String envVar) {
        Object value = options != null ? options.get(optionKey) : null;
        if (value != null) {
            return value.toString();
        }
        return System.getenv(envVar);
    }
}

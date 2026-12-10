package ai.stls.core.providers;

import java.util.Map;

/** Port of KeyProvider in python/stls-core and node/stls-core (providers/base.ts). */
public interface KeyProvider {
    String getName();

    KeyProviderClient createProviderClient(String host, int port, Map<String, Object> options);

    KeyProviderServer createProviderServer(int port, Map<String, Object> options);
}

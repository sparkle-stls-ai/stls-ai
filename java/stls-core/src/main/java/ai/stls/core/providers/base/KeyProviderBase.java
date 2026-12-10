package ai.stls.core.providers.base;

import ai.stls.core.providers.KeyProvider;
import ai.stls.core.providers.KeyProviderClient;
import ai.stls.core.providers.KeyProviderServer;

import java.util.Map;

/**
 * Selection: {@code KEY_PROVIDER_NAME=base}.
 *
 * Port of KeyProviderBase in python/stls-core and node/stls-core
 * (providers/base.ts).
 */
public final class KeyProviderBase implements KeyProvider {

    @Override
    public String getName() {
        return "base";
    }

    @Override
    public KeyProviderClient createProviderClient(String host, int port, Map<String, Object> options) {
        return new KeyProviderClientBase();
    }

    @Override
    public KeyProviderServer createProviderServer(int port, Map<String, Object> options) {
        return new KeyProviderServerBase();
    }
}

package ai.stls.core.providers.pqc;

import ai.stls.core.providers.KeyProvider;
import ai.stls.core.providers.KeyProviderClient;
import ai.stls.core.providers.KeyProviderServer;

import java.util.Map;

/** Selection: {@code KEY_PROVIDER_NAME=pqc}. Port of KeyProviderPQC (providers/pqc.ts). */
public final class KeyProviderPqc implements KeyProvider {

    @Override
    public String getName() {
        return "pqc";
    }

    @Override
    public KeyProviderClient createProviderClient(String host, int port, Map<String, Object> options) {
        return new KeyProviderClientPqc();
    }

    @Override
    public KeyProviderServer createProviderServer(int port, Map<String, Object> options) {
        return new KeyProviderServerPqc();
    }
}

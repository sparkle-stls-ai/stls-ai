package ai.stls.samples.springboot.server;

import ai.stls.core.providers.GetSessionProviderOptions;
import ai.stls.core.providers.KeySessionProvider;
import ai.stls.core.providers.KeySessionProviderFactory;
import ai.stls.core.providers.KeySessionProviderType;
import ai.stls.core.session.SessionCache;
import ai.stls.core.session.SessionCacheFactory;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.Locale;

/**
 * Builds the {@link SessionCache} and, unless the provider is "pqc", the
 * {@link KeySessionProvider} once at startup — same one-time-await
 * pattern as samples/server/13_server_core's {@code server.ts}. Not a
 * plain {@code @Bean} method because "pqc" deliberately has no
 * {@link KeySessionProvider} at all (it derives a fresh session key per
 * handshake via the KEM, see {@code HandshakePqc}): keeping that as a
 * nullable field on a real component avoids the ambiguity of a
 * {@code @Bean} method returning {@code null}.
 */
@Component
public class StlsServerState {

    private static final Logger LOG = LoggerFactory.getLogger(StlsServerState.class);

    private final String providerName;
    private final int port;

    private SessionCache sessionCache;
    private KeySessionProvider keySessionProvider;

    public StlsServerState(
            @Value("${KEY_PROVIDER_NAME:base}") String providerName,
            @Value("${server.port}") int port) {
        this.providerName = providerName.trim().toLowerCase(Locale.ROOT);
        this.port = port;
    }

    @PostConstruct
    public void init() throws Exception {
        sessionCache = SessionCacheFactory.build();

        if (!providerName.equals("pqc")) {
            keySessionProvider = KeySessionProviderFactory.getSessionProvider(
                            GetSessionProviderOptions.of(KeySessionProviderType.SERVER)
                                    .withName(providerName)
                                    .withPort(port))
                    .get();
        }

        LOG.info("20_server_springboot ready (KEY_PROVIDER_NAME={})", providerName);
    }

    public String providerName() {
        return providerName;
    }

    public SessionCache sessionCache() {
        return sessionCache;
    }

    /** {@code null} when {@code providerName} is "pqc" — see the class Javadoc. */
    public KeySessionProvider keySessionProvider() {
        return keySessionProvider;
    }
}

package ai.stls.core.providers.arqit;

import java.util.Locale;
import java.util.UUID;

import static ai.stls.core.providers.arqit.ArqitKeyStoreConstants.DEFAULT_NAMESPACE;
import static ai.stls.core.providers.arqit.ArqitKeyStoreConstants.DEFAULT_PENDING_TTL_SECONDS;
import static ai.stls.core.providers.arqit.ArqitKeyStoreConstants.DEFAULT_REDIS_URL;
import static ai.stls.core.providers.arqit.ArqitKeyStoreConstants.DEFAULT_SESSION_TTL_SECONDS;
import static ai.stls.core.providers.arqit.ArqitKeyStoreConstants.ENV_KEY_STORE_BACKEND;
import static ai.stls.core.providers.arqit.ArqitKeyStoreConstants.ENV_KEY_STORE_PENDING_TTL;
import static ai.stls.core.providers.arqit.ArqitKeyStoreConstants.ENV_KEY_STORE_REDIS_NAMESPACE;
import static ai.stls.core.providers.arqit.ArqitKeyStoreConstants.ENV_KEY_STORE_REDIS_URL;
import static ai.stls.core.providers.arqit.ArqitKeyStoreConstants.ENV_KEY_STORE_SESSION_TTL;

/**
 * Builds the appropriate {@link ArqitKeyStore} backend based on
 * {@code KEY_STORE_BACKEND}. Port of {@code ArqitKeyStoreFactory} in
 * python/stls-core's {@code stls_core_providers_keystore.py}.
 */
public final class ArqitKeyStoreFactory {

    private ArqitKeyStoreFactory() {
    }

    /**
     * @param namespace  explicit Redis namespace; {@code null} reads
     *                   {@code KEY_STORE_REDIS_NAMESPACE} (default {@code "default"}).
     * @param role       {@code "server"} (default) or {@code "client"}. Determines
     *                   the Redis sub-namespace and the ZREM-on-deliver behavior:
     *                   server — {@code {ns}:server}, no ZREM, shared across replicas;
     *                   client — {@code {ns}:client:{instanceId}}, isolated per
     *                   instance, avoiding collisions between concurrent client sessions.
     * @param instanceId unique id per client instance; ignored for the
     *                   server role. If {@code null} and {@code role} is
     *                   {@code "client"}, one is generated automatically.
     */
    public static ArqitKeyStore build(String namespace, String role, String instanceId) {
        String backend = System.getenv().getOrDefault(ENV_KEY_STORE_BACKEND, "memory").strip().toLowerCase(Locale.ROOT);

        if (backend.equals("redis")) {
            String url = System.getenv().getOrDefault(ENV_KEY_STORE_REDIS_URL, DEFAULT_REDIS_URL);
            String baseNs = namespace != null ? namespace
                    : System.getenv().getOrDefault(ENV_KEY_STORE_REDIS_NAMESPACE, DEFAULT_NAMESPACE);
            long pendingTtl = parseLong(ENV_KEY_STORE_PENDING_TTL, DEFAULT_PENDING_TTL_SECONDS);
            long sessionTtl = parseLong(ENV_KEY_STORE_SESSION_TTL, DEFAULT_SESSION_TTL_SECONDS);

            String ns;
            boolean zrem;
            if ("client".equals(role)) {
                String iid = instanceId != null ? instanceId : UUID.randomUUID().toString();
                ns = baseNs + ":client:" + iid;
                zrem = true; // cleanup after delivery: independent process
            } else {
                ns = baseNs + ":server"; // shared across Cloud Run replicas
                zrem = false; // no ZREM: replicas must find the same kid
            }

            return new RedisArqitKeyStore(url, ns, pendingTtl, sessionTtl, zrem);
        }

        if (backend.equals("memory")) {
            return new InMemoryArqitKeyStore();
        }

        throw new IllegalArgumentException(
                "KEY_STORE_BACKEND='" + backend + "' not recognized. Supported values: 'memory' (default), 'redis'.");
    }

    public static ArqitKeyStore build(String role) {
        return build(null, role, null);
    }

    /**
     * Builds the store used ONLY for the device-level owner lock
     * (python/stls-core issue #38) — deliberately independent of
     * {@link #build}'s own per-role/per-instance namespacing. Scoped
     * to just the base namespace ({@code stls:ks:{baseNs}:device-lock}),
     * shared by every provider process authenticating the SAME device,
     * regardless of role. Reusing {@link #build}'s own namespacing here
     * would not work: the client role deliberately gets a fresh random
     * instance id per process (to isolate concurrent sessions' kid
     * pools), so two client replicas for the same device would never
     * land on the same lock key — defeating the lock's whole purpose.
     *
     * <p>Returns an {@link InMemoryArqitKeyStore} (whose owner-lock
     * methods are no-ops) when {@code KEY_STORE_BACKEND} isn't
     * {@code "redis"}: no cross-process sharing is possible for that
     * backend in the first place, so there's nothing to guard.
     */
    public static ArqitKeyStore buildOwnerLockStore(String namespace) {
        String backend = System.getenv().getOrDefault(ENV_KEY_STORE_BACKEND, "memory").strip().toLowerCase(Locale.ROOT);
        if (!backend.equals("redis")) {
            return new InMemoryArqitKeyStore();
        }

        String url = System.getenv().getOrDefault(ENV_KEY_STORE_REDIS_URL, DEFAULT_REDIS_URL);
        String baseNs = namespace != null ? namespace
                : System.getenv().getOrDefault(ENV_KEY_STORE_REDIS_NAMESPACE, DEFAULT_NAMESPACE);
        // pendingTtl/sessionTtl/zremOnDeliver are never exercised on
        // this instance — only try/renew/releaseOwnerLock are ever
        // called on it — so their values here are irrelevant.
        return new RedisArqitKeyStore(url, baseNs + ":device-lock",
                DEFAULT_PENDING_TTL_SECONDS, DEFAULT_SESSION_TTL_SECONDS, false);
    }

    public static ArqitKeyStore buildOwnerLockStore() {
        return buildOwnerLockStore(null);
    }

    private static long parseLong(String envVar, long defaultValue) {
        String raw = System.getenv(envVar);
        return raw != null ? Long.parseLong(raw) : defaultValue;
    }
}

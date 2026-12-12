package ai.stls.core.providers.arqit;

import ai.stls.core.providers.KeyProviderClient;
import ai.stls.core.providers.KeySessionProvider;
import ai.stls.core.providers.KeySessionProviderType;

import kotlin.Unit;
import kotlin.jvm.functions.Function0;
import kotlin.jvm.functions.Function1;
import uk.arqit.device.common.authentication.AuthenticationClientConfig;
import uk.arqit.device.common.authentication.AuthenticationSession;
import uk.arqit.device.common.authentication.AuthenticationSessionManager;
import uk.arqit.device.common.datatypes.Curve;
import uk.arqit.device.common.metadatastore.FileSystemDeviceMetadataStore;
import uk.arqit.device.peering.TypedKey;
import uk.arqit.device.peering.clients.PeeringClientConfig;
import uk.arqit.device.peering.clients.common.MLKEM;
import uk.arqit.device.peering.clients.sockets.SocketInitiatorClient;
import uk.arqit.device.provisioning.client.ProvisioningClient;
import uk.arqit.device.provisioning.client.ProvisioningClientConfig;

import java.io.IOException;
import java.lang.System.Logger.Level;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import static ai.stls.core.providers.arqit.ArqitKeyStoreConstants.DEFAULT_OWNER_LOCK_TTL_SECONDS;
import static ai.stls.core.providers.arqit.ArqitKeyStoreConstants.ENV_ARQIT_PY_OWNER_LOCK_TTL;

/**
 * CLIENT (initiator): authenticates against the real Arqit cloud via
 * the real Java SDK and negotiates the bilocation + P2P keys in a
 * dedicated daemon thread. Port of python/stls-core's
 * {@code KeyProviderClientArqitPy} in
 * {@code stls_core_providers_arqit_py.py} — same scope: device
 * registration is NOT handled here (assumed already done out-of-band
 * against the same Arqit account/cluster used by {@code arqit_py}),
 * only authentication + reprovisioning fallback + peering.
 *
 * <p>Only the "socket" transport is wired; see
 * {@link ArqitDeviceConfig}'s Javadoc for the deliberate MQTT/SSL gaps.
 */
public final class KeyProviderClientArqit implements KeyProviderClient {

    private static final System.Logger LOG = System.getLogger(KeyProviderClientArqit.class.getName());
    // Context classloader set explicitly from this class's OWN defining
    // loader (ArqitIsolatedClassLoader, see KeyProviderFactory) rather
    // than left to the default thread-creation-time inheritance: the
    // SDK's own internal Kotlin coroutine dispatcher threads, spawned
    // lazily the first time its Ktor HTTP engine is touched, pick up
    // whichever context classloader is active on the thread that
    // triggers that lazy init — which is reliably THIS thread's,
    // explicitly set, never whatever classloader happened to be active
    // on whichever caller first triggered this static field's init.
    private static final ExecutorService EXECUTOR = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "stls-arqit-client-start");
        t.setDaemon(true);
        t.setContextClassLoader(KeyProviderClientArqit.class.getClassLoader());
        return t;
    });

    private final ArqitDeviceConfig config;
    private final ArqitKeyStore keyStore;
    private final ArqitKeyStore ownerLockStore;
    private final String ownerId;
    private final int ownerLockTtlSeconds;
    private volatile KeySessionProviderArqit session;

    public KeyProviderClientArqit(Path configPath, String transport) {
        if (!transport.toLowerCase(Locale.ROOT).equals("socket")) {
            throw new IllegalArgumentException(
                    "[KeyProviderClientArqit] transport=" + transport
                            + " not supported yet — only \"socket\" is wired in this port.");
        }
        try {
            this.config = ArqitDeviceConfig.fromFile(configPath);
        } catch (IOException e) {
            throw new IllegalArgumentException("[KeyProviderClientArqit] failed to read config: " + configPath, e);
        }
        String instanceId = UUID.randomUUID().toString();
        this.keyStore = ArqitKeyStoreFactory.build(null, "client", instanceId);
        this.ownerLockStore = ArqitKeyStoreFactory.buildOwnerLockStore();
        this.ownerId = ProcessHandle.current().pid() + ":" + instanceId.substring(0, 8);
        this.ownerLockTtlSeconds = parseInt(System.getenv(ENV_ARQIT_PY_OWNER_LOCK_TTL), DEFAULT_OWNER_LOCK_TTL_SECONDS);
    }

    @Override
    public CompletableFuture<Void> start() {
        return CompletableFuture.runAsync(this::startBlocking, EXECUTOR);
    }

    private void startBlocking() {
        synchronized (ArqitProviderSupport.START_LOCK) {
            // Device-level owner lock (see RedisArqitKeyStore's
            // try/renew/releaseOwnerLock Javadoc): checked first,
            // before touching the real cloud at all. Held only for the
            // duration of this call (released in finally below, not
            // kept for the life of the process) — a CLIENT session is
            // short-lived, so different replicas can take turns.
            Optional<String> conflictingOwner = ownerLockStore.tryAcquireOwnerLock(ownerId, ownerLockTtlSeconds);
            if (conflictingOwner.isPresent()) {
                throw new IllegalStateException(
                        "[KeyProviderClientArqit] refusing to start: this device is currently being "
                                + "authenticated by " + conflictingOwner.get() + " (this process: " + ownerId + ").");
            }
            try {
                LOG.log(Level.INFO, "[KeyProviderClientArqit] start transport=socket");

                FileSystemDeviceMetadataStore metadataStore =
                        new FileSystemDeviceMetadataStore(config.deviceMetadataFilepath);

                AuthenticationClientConfig authConfig = new AuthenticationClientConfig(
                        metadataStore, config.domainName, config.useTls,
                        config.httpRequestTimeoutMs, config.httpConnectionTimeoutMs, config.expiryTimeToleranceMs);

                ProvisioningClient provisioningClient = new ProvisioningClient(
                        new ProvisioningClientConfig(metadataStore, config.domainName, config.useTls,
                                config.httpRequestTimeoutMs, config.httpConnectionTimeoutMs));

                // reprovision_handler: AuthenticationSessionManager.authenticateDeviceJavaCompat()
                // falls back to this when the device is still at the bootstrap
                // stage and plain re-auth also fails. See the Python original's
                // own comment on why passing a real handler (not a no-op) matters.
                Function1<AuthenticationSession, Unit> reprovisionHandler = authSession -> {
                    provisioningClient.transitionProvisioningStateJavaCompat(authSession).join();
                    return Unit.INSTANCE;
                };

                AuthenticationSessionManager authManager = new AuthenticationSessionManager(authConfig, reprovisionHandler);
                authManager.setAutoRefreshJavaCompat(true).join();
                authManager.authenticateDeviceJavaCompat().join();
                LOG.log(Level.INFO, "[KeyProviderClientArqit] authentication completed");

                ArqitKeyNotifier notifier = new ArqitKeyNotifier(keyStore, null);

                // MQTT fields (11-17) stay null — this port only wires the
                // "socket" transport. The remaining non-null trailing
                // positions mirror a previously-verified-working real-cloud
                // Java integration (true/httpConnectionTimeoutMs/false/""/
                // null for mqttMaxInflightMessages/30/rate-limiter disabled)
                // — SDK 26.06 added domainName+useTls (replacing the old
                // per-service URL fields), httpConnectionTimeoutMs, and
                // inbound rate-limiting (left disabled here: this is the
                // CLIENT/initiator role, and rate-limiting governs inbound
                // connections, a receiver-side concern — see
                // KeyProviderServerArqit for the receiver side).
                PeeringClientConfig peeringConfig = new PeeringClientConfig(
                        config.socketReceiverIpAddress, config.socketReceiverPort, config.socketListeningPort,
                        config.region, metadataStore, config.domainName, config.useTls, config.hashFunction,
                        config.supportedHashFunctions, config.socketTimeoutMs,
                        null, null, null, null, null, null, null,
                        true, config.httpRequestTimeoutMs, config.httpConnectionTimeoutMs, false, "", null,
                        null, 30, false, null, null);
                SocketInitiatorClient client = new SocketInitiatorClient(peeringConfig);

                // Built BEFORE starting the negotiation thread, not after — see
                // KeySessionProviderArqit's constructor, which snapshots
                // keyStore.startupSeenKeys() to pre-seed its delivered-set.
                // Building this after the join would discard the keys THIS
                // SAME negotiation just delivered as "already seen".
                session = new KeySessionProviderArqit(
                        KeySessionProviderType.CLIENT, keyStore, config.socketReceiverIpAddress);

                Function0<AuthenticationSession> sessionSupplier =
                        () -> authManager.getAuthenticationSessionJavaCompat().join();
                Curve curve = Curve.valueOf(config.curve);

                Thread negotiationThread = new Thread(() -> {
                    try {
                        // MLKEM.NoKEM: preserves the pre-26.06 classical-only
                        // (non-hybrid-PQC) bilocation/P2P key agreement this
                        // provider already implements — hybrid PQC bilocation
                        // is Arqit's own new SDK feature, not yet wired here.
                        client.agreeBilocationKeyJavaCompat(sessionSupplier, notifier, curve, MLKEM.NoKEM).join();
                        TypedKey lastKey = notifier.getCurrentBilocationKey();
                        if (lastKey != null) {
                            for (int i = 0; i < 10; i++) {
                                client.agreeP2PKeyJavaCompat(lastKey, notifier, curve, MLKEM.NoKEM).join();
                            }
                        }
                    } catch (Exception e) {
                        LOG.log(Level.ERROR, "[KeyProviderClientArqit] negotiation error", e);
                    }
                }, "stls-arqit-client-negotiate");
                negotiationThread.setDaemon(true);
                negotiationThread.setContextClassLoader(KeyProviderClientArqit.class.getClassLoader());
                negotiationThread.start();
                LOG.log(Level.INFO, "[KeyProviderClientArqit] negotiation thread started");

                // Join (still holding START_LOCK) instead of returning
                // immediately — see ArqitProviderSupport.START_LOCK's Javadoc
                // and the Python original's own comment: letting a second
                // start() begin while this negotiation is still connecting
                // is the exact scenario that previously broke the socket
                // bilocation handshake under real concurrency.
                negotiationThread.join(30_000);
                if (negotiationThread.isAlive()) {
                    LOG.log(Level.WARNING, "[KeyProviderClientArqit] negotiation still running after 30s — "
                            + "releasing the process-wide start() lock anyway so other sessions aren't blocked");
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException("[KeyProviderClientArqit] interrupted during start()", e);
            } finally {
                ownerLockStore.releaseOwnerLock(ownerId);
            }
        }
    }

    @Override
    public KeySessionProvider createProviderSession() {
        if (session == null) {
            throw new IllegalStateException("[KeyProviderClientArqit] start() not yet called");
        }
        return session;
    }

    @Override
    public CompletableFuture<Void> stop() {
        LOG.log(Level.INFO, "[KeyProviderClientArqit] stop()");
        return CompletableFuture.completedFuture(null);
    }

    private static int parseInt(String raw, int defaultValue) {
        return raw != null ? Integer.parseInt(raw) : defaultValue;
    }
}

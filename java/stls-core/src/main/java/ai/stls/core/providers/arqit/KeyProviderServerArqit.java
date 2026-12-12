package ai.stls.core.providers.arqit;

import ai.stls.core.providers.KeyProviderServer;
import ai.stls.core.providers.KeySessionProvider;
import ai.stls.core.providers.KeySessionProviderType;

import kotlin.Unit;
import kotlin.jvm.functions.Function0;
import kotlin.jvm.functions.Function1;
import uk.arqit.device.common.authentication.AuthenticationClientConfig;
import uk.arqit.device.common.authentication.AuthenticationSession;
import uk.arqit.device.common.authentication.AuthenticationSessionManager;
import uk.arqit.device.common.metadatastore.FileSystemDeviceMetadataStore;
import uk.arqit.device.peering.clients.PeeringClientConfig;
import uk.arqit.device.peering.clients.sockets.SocketReceiverClient;
import uk.arqit.device.peering.utils.KeyManager;
import uk.arqit.device.policy.client.PolicyClient;
import uk.arqit.device.policy.client.PolicyClientConfig;
import uk.arqit.device.policy.policystore.FileSystemDevicePolicyStore;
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
import java.util.concurrent.atomic.AtomicBoolean;

import static ai.stls.core.providers.arqit.ArqitKeyStoreConstants.DEFAULT_OWNER_LOCK_TTL_SECONDS;
import static ai.stls.core.providers.arqit.ArqitKeyStoreConstants.ENV_ARQIT_PY_OWNER_LOCK_TTL;

/**
 * SERVER (receiver): authenticates against the real Arqit cloud via
 * the real Java SDK and listens for peering in a dedicated daemon
 * thread, for the life of the process. Port of python/stls-core's
 * {@code KeyProviderServerArqitPy} in
 * {@code stls_core_providers_arqit_py.py} — same scope note as
 * {@link KeyProviderClientArqit}: no device registration here.
 *
 * <p>Only the "socket" transport is wired; see
 * {@link ArqitDeviceConfig}'s Javadoc for the deliberate MQTT/SSL gaps.
 */
public final class KeyProviderServerArqit implements KeyProviderServer {

    private static final System.Logger LOG = System.getLogger(KeyProviderServerArqit.class.getName());
    // See KeyProviderClientArqit's identical field for why the context
    // classloader is set explicitly here rather than left to inheritance.
    private static final ExecutorService EXECUTOR = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "stls-arqit-server-start");
        t.setDaemon(true);
        t.setContextClassLoader(KeyProviderServerArqit.class.getClassLoader());
        return t;
    });

    private final ArqitDeviceConfig config;
    private final ArqitKeyStore keyStore;
    private final ArqitKeyStore ownerLockStore;
    private final String ownerId;
    private final int ownerLockTtlSeconds;
    private volatile KeySessionProviderArqit session;
    /** Handle to the SDK's own receiver, needed in stop() to release the listening socket. */
    private volatile SocketReceiverClient sdkReceiver;
    private final AtomicBoolean cancelled = new AtomicBoolean(false);
    private final AtomicBoolean ownerLockStopped = new AtomicBoolean(false);

    public KeyProviderServerArqit(Path configPath, String transport) {
        if (!transport.toLowerCase(Locale.ROOT).equals("socket")) {
            throw new IllegalArgumentException(
                    "[KeyProviderServerArqit] transport=" + transport
                            + " not supported yet — only \"socket\" is wired in this port.");
        }
        try {
            this.config = ArqitDeviceConfig.fromFile(configPath);
        } catch (IOException e) {
            throw new IllegalArgumentException("[KeyProviderServerArqit] failed to read config: " + configPath, e);
        }
        this.keyStore = ArqitKeyStoreFactory.build("server");
        this.ownerLockStore = ArqitKeyStoreFactory.buildOwnerLockStore();
        this.ownerId = ProcessHandle.current().pid() + ":" + UUID.randomUUID().toString().substring(0, 8);
        this.ownerLockTtlSeconds = parseInt(System.getenv(ENV_ARQIT_PY_OWNER_LOCK_TTL), DEFAULT_OWNER_LOCK_TTL_SECONDS);
    }

    @Override
    public CompletableFuture<Void> start() {
        return CompletableFuture.runAsync(this::startBlocking, EXECUTOR);
    }

    private void startBlocking() {
        synchronized (ArqitProviderSupport.START_LOCK) {
            // Checked first, before touching the real cloud at all: a
            // second owner process for the same device must fail fast
            // here. Unlike the CLIENT role, this lock is held for the
            // life of the process (renewed below), released only in stop().
            Optional<String> conflictingOwner = ownerLockStore.tryAcquireOwnerLock(ownerId, ownerLockTtlSeconds);
            if (conflictingOwner.isPresent()) {
                throw new IllegalStateException(
                        "[KeyProviderServerArqit] refusing to start as a second owner: this namespace's "
                                + "device is already owned by " + conflictingOwner.get()
                                + " (this process: " + ownerId + ").");
            }

            LOG.log(Level.INFO, "[KeyProviderServerArqit] start transport=socket");

            FileSystemDeviceMetadataStore metadataStore =
                    new FileSystemDeviceMetadataStore(config.deviceMetadataFilepath);
            FileSystemDevicePolicyStore policyStore =
                    new FileSystemDevicePolicyStore(config.devicePolicyFilepath);
            PolicyClient policyClient = new PolicyClient(
                    new PolicyClientConfig(metadataStore, policyStore, config.domainName, config.useTls,
                            config.httpRequestTimeoutMs, config.httpConnectionTimeoutMs));

            AuthenticationClientConfig authConfig = new AuthenticationClientConfig(
                    metadataStore, config.domainName, config.useTls,
                    config.httpRequestTimeoutMs, config.httpConnectionTimeoutMs, config.expiryTimeToleranceMs);
            ProvisioningClient provisioningClient = new ProvisioningClient(
                    new ProvisioningClientConfig(metadataStore, config.domainName, config.useTls,
                            config.httpRequestTimeoutMs, config.httpConnectionTimeoutMs));
            Function1<AuthenticationSession, Unit> reprovisionHandler = authSession -> {
                provisioningClient.transitionProvisioningStateJavaCompat(authSession).join();
                return Unit.INSTANCE;
            };
            AuthenticationSessionManager authManager = new AuthenticationSessionManager(authConfig, reprovisionHandler);
            authManager.setAutoRefreshJavaCompat(true).join();
            authManager.authenticateDeviceJavaCompat().join();
            LOG.log(Level.INFO, "[KeyProviderServerArqit] authentication completed");

            KeyManager sdkKeyManager = new KeyManager();
            ArqitKeyNotifier notifier = new ArqitKeyNotifier(keyStore, sdkKeyManager);

            // receiverIPAddress/receiverPort (1st/2nd) are unused by a
            // receiver in practice, but a previously-verified-working
            // real-cloud Java integration never passes null/0 for them
            // even on the receiver side — passing the config's own
            // values here (rather than a literal null/0) mirrors that
            // and avoids relying on unconfirmed null-handling in the
            // real SDK. See KeyProviderClientArqit's own PeeringClientConfig
            // call for the trailing-arguments rationale (domainName/useTls,
            // httpConnectionTimeoutMs, and inbound rate-limiting — left
            // disabled here too, same reasoning: no rate limiting existed
            // before SDK 26.06, so this preserves prior behavior rather
            // than silently turning it on).
            PeeringClientConfig peeringConfig = new PeeringClientConfig(
                    config.socketReceiverIpAddress, config.socketReceiverPort, config.socketListeningPort,
                    config.region, metadataStore, config.domainName, config.useTls, config.hashFunction,
                    config.supportedHashFunctions, config.socketTimeoutMs,
                    null, null, null, null, null, null, null,
                    true, config.httpRequestTimeoutMs, config.httpConnectionTimeoutMs, false, "", null,
                    null, 30, false, null, null);
            SocketReceiverClient server = new SocketReceiverClient(peeringConfig, policyClient);
            sdkReceiver = server;
            LOG.log(Level.INFO, "[KeyProviderServerArqit] listening on port {0}", config.socketListeningPort);

            session = new KeySessionProviderArqit(KeySessionProviderType.SERVER, keyStore, null);

            Function0<AuthenticationSession> sessionSupplier =
                    () -> authManager.getAuthenticationSessionJavaCompat().join();

            Thread listenThread = new Thread(() -> {
                try {
                    server.listenForKeyNegotiationJavaCompat(sessionSupplier, config.region, notifier, sdkKeyManager).join();
                    while (!cancelled.get()) {
                        Thread.sleep(2_000);
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } catch (Exception e) {
                    LOG.log(Level.ERROR, "[KeyProviderServerArqit] listen error", e);
                }
            }, "stls-arqit-server-listen");
            listenThread.setDaemon(true);
            listenThread.setContextClassLoader(KeyProviderServerArqit.class.getClassLoader());
            listenThread.start();
            LOG.log(Level.INFO, "[KeyProviderServerArqit] listen thread started");

            Thread renewThread = new Thread(() -> {
                while (!ownerLockStopped.get()) {
                    try {
                        Thread.sleep(Math.max(1_000L, ownerLockTtlSeconds * 1_000L / 3));
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        return;
                    }
                    if (ownerLockStopped.get()) {
                        return;
                    }
                    try {
                        ownerLockStore.renewOwnerLock(ownerId, ownerLockTtlSeconds);
                    } catch (Exception e) {
                        LOG.log(Level.WARNING, "[KeyProviderServerArqit] owner-lock renewal failed", e);
                    }
                }
            }, "stls-arqit-owner-lock-renew");
            renewThread.setDaemon(true);
            renewThread.start();
        }
    }

    @Override
    public KeySessionProvider createProviderSession() {
        if (session == null) {
            throw new IllegalStateException("[KeyProviderServerArqit] start() not yet called");
        }
        return session;
    }

    @Override
    public CompletableFuture<Void> stop() {
        return CompletableFuture.runAsync(() -> {
            LOG.log(Level.INFO, "[KeyProviderServerArqit] stop()");
            cancelled.set(true);
            ownerLockStopped.set(true);
            ownerLockStore.releaseOwnerLock(ownerId);
            SocketReceiverClient receiver = sdkReceiver;
            if (receiver != null) {
                try {
                    receiver.endKeyNegotiation();
                } catch (Exception e) {
                    LOG.log(Level.WARNING, "[KeyProviderServerArqit] stop(): error closing SDK listener "
                            + "(probably never started)", e);
                }
            }
        });
    }

    private static int parseInt(String raw, int defaultValue) {
        return raw != null ? Integer.parseInt(raw) : defaultValue;
    }
}

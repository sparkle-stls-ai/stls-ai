package ai.stls.core.providers.arqit;

import ai.stls.core.providers.KeySessionProvider;
import ai.stls.core.providers.KeySessionProviderType;

import java.util.NoSuchElementException;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.locks.ReentrantLock;

import static ai.stls.core.providers.arqit.ArqitKeyStoreConstants.DEFAULT_WAIT_TIMEOUT_SECONDS;

/**
 * {@link KeySessionProvider} that delegates to an {@link ArqitKeyStore}
 * populated by Arqit peering. Port of {@code KeySessionProviderArqitPy}
 * in python/stls-core's {@code stls_core_providers_arqit_py.py}.
 *
 * <p>{@link #getSessionKeyIdentifier} waits for a key from peering
 * (with a 30s timeout). On the CLIENT side, each instance typically
 * serves a single session, and the first available key is the correct
 * one. On the SERVER side (long-running — a single instance serves the
 * whole life of the process, see the not-yet-ported
 * {@code KeyProviderServerArqit.createProviderSession}), the provider
 * must instead serve multiple handshakes over time: each call waits
 * for a key NOT YET delivered by a previous call, so it never reuses
 * the first handshake's kid forever once peering has negotiated new
 * keys meanwhile. {@link #getSessionKeyData} reads from the store by
 * {@code keyId}.
 *
 * <p>Blocking by construction (every store call here can take up to
 * the wait timeout) — bridged to this interface's
 * {@code CompletableFuture}-returning methods via a dedicated daemon
 * executor, mirroring Python's {@code loop.run_in_executor()}. Unlike
 * the Python original, the whole resolve-then-claim sequence runs
 * inside a single {@link ReentrantLock} held for the full operation —
 * a strict superset of the narrower {@code asyncio.Lock} scope Python
 * uses (which excludes the {@code mark_delivered}/field-assignment
 * tail), with no behavioral difference since those calls are
 * idempotent and safe to run while holding it. The lock still exists
 * for the same reason it does in Python: on the SERVER side this one
 * instance is shared by every incoming handshake for the whole process
 * lifetime, so concurrent handshakes call {@link #getSessionKeyIdentifier}
 * concurrently on the SAME instance — without it, two concurrent calls
 * could each read the delivered-set before either adds its own result,
 * racing on which kid each one claims.
 */
public final class KeySessionProviderArqit implements KeySessionProvider {

    private static final ExecutorService EXECUTOR = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "stls-arqit-key-wait");
        t.setDaemon(true);
        return t;
    });

    private final KeySessionProviderType sessionType;
    private final ArqitKeyStore keyStore;
    private final String peerIdentity;
    private final ReentrantLock keyLock = new ReentrantLock();

    /** Set only by an explicit call to {@link #setSessionKeyIdentifier}. */
    private volatile String pinnedKeyIdentifier;

    /**
     * All kids ever returned by {@link #getSessionKeyIdentifier} over
     * this instance's lifetime — used on the SERVER side to avoid
     * re-delivering the same kid to a new handshake. Pre-populated
     * with {@link ArqitKeyStore#startupSeenKeys}: if the server
     * process restarts against a Redis-backed store, the pending ZSET
     * still holds keys from previous sessions; without this
     * pre-population the server would reuse them, mismatching the
     * client.
     */
    private final Set<String> deliveredKeyIds = ConcurrentHashMap.newKeySet();

    /**
     * Last kid auto-resolved by {@link #getSessionKeyIdentifier}
     * (not pinned) — used only as a fallback in
     * {@link #getSessionKeyData} when the direct lookup fails, for
     * compatibility with a caller that doesn't yet know the exact kid
     * at lookup time (same role as Python's own fallback, kept for
     * parity even though this Java port has no equivalent lazy caller
     * yet).
     */
    private volatile String lastResolvedKeyIdentifier;

    public KeySessionProviderArqit(KeySessionProviderType sessionType, ArqitKeyStore keyStore, String peerIdentity) {
        this.sessionType = sessionType;
        this.keyStore = keyStore;
        this.peerIdentity = peerIdentity;
        this.deliveredKeyIds.addAll(keyStore.startupSeenKeys());
    }

    @Override
    public KeySessionProviderType getSessionType() {
        return sessionType;
    }

    @Override
    public CompletableFuture<String> getSessionKeyIdentifier(String hintKid) {
        String pinned = pinnedKeyIdentifier;
        if (pinned != null) {
            return CompletableFuture.completedFuture(pinned);
        }
        return CompletableFuture.supplyAsync(() -> resolveBlocking(hintKid), EXECUTOR);
    }

    private String resolveBlocking(String hintKid) {
        keyLock.lock();
        try {
            String keyId;
            if (hintKid != null) {
                ArqitKeyStore.KeyEntry found = waitForExactKid(hintKid);
                if (found == null) {
                    throw new ArqitKeyTimeoutException(
                            "[KeySessionProviderArqit] hint_kid=" + hintKid + " never became available within 30s");
                }
                keyId = hintKid;
            } else {
                var result = keyStore.waitForNewKey(Set.copyOf(deliveredKeyIds), DEFAULT_WAIT_TIMEOUT_SECONDS);
                if (result.isEmpty()) {
                    throw new ArqitKeyTimeoutException(
                            "[KeySessionProviderArqit] No new key available within 30s ("
                                    + deliveredKeyIds.size() + " already delivered previously)");
                }
                keyId = result.get().keyId();
            }
            deliveredKeyIds.add(keyId);
            lastResolvedKeyIdentifier = keyId;
            keyStore.markDelivered(keyId);
            return keyId;
        } finally {
            keyLock.unlock();
        }
    }

    private ArqitKeyStore.KeyEntry waitForExactKid(String hintKid) {
        long deadline = System.nanoTime() + (long) (DEFAULT_WAIT_TIMEOUT_SECONDS * 1_000_000_000L);
        while (System.nanoTime() < deadline) {
            var data = keyStore.get(hintKid);
            if (data.isPresent()) {
                return new ArqitKeyStore.KeyEntry(hintKid, data.get());
            }
            try {
                Thread.sleep(300);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return null;
            }
        }
        return null;
    }

    @Override
    public void setSessionKeyIdentifier(String sessionKeyIdentifier) {
        pinnedKeyIdentifier = sessionKeyIdentifier;
        deliveredKeyIds.add(sessionKeyIdentifier);
        keyStore.markDelivered(sessionKeyIdentifier);
    }

    @Override
    public CompletableFuture<byte[]> getSessionKeyData(String sessionKeyIdentifier) {
        return CompletableFuture.supplyAsync(() -> {
            var data = keyStore.get(sessionKeyIdentifier);
            if (data.isEmpty() && lastResolvedKeyIdentifier != null) {
                data = keyStore.get(lastResolvedKeyIdentifier);
            }
            if (data.isEmpty()) {
                throw new NoSuchElementException(
                        "[KeySessionProviderArqit] key not found: sessionKeyIdentifier=" + sessionKeyIdentifier
                                + " (fallback lastResolved=" + lastResolvedKeyIdentifier + ")");
            }
            return data.get();
        }, EXECUTOR);
    }

    @Override
    public String getPeerIdentity() {
        return peerIdentity;
    }

    /**
     * Evicts the kid from the underlying {@link ArqitKeyStore}. Safe
     * and immediate for {@link InMemoryArqitKeyStore} and
     * {@link RedisArqitKeyStore}'s client role; a documented no-op for
     * {@link RedisArqitKeyStore}'s server role — see
     * {@link ArqitKeyStore#remove}'s Javadoc.
     */
    @Override
    public void releaseSessionKeyData(String sessionKeyIdentifier) {
        keyStore.remove(sessionKeyIdentifier);
    }
}

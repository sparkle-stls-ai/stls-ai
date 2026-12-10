package ai.stls.core.providers.arqit;

import kotlin.Unit;
import kotlin.coroutines.Continuation;
import uk.arqit.device.peering.TypedKey;
import uk.arqit.device.peering.utils.IKeyManager;
import uk.arqit.device.peering.utils.IKeyNotifier;
import uk.arqit.device.peering.utils.KeyType;

/**
 * Implements the real Arqit Java SDK's {@code IKeyNotifier} callback,
 * invoked by the SDK for every key negotiated during peering. Port of
 * python/stls-core's {@code _ArqitPyKeyNotifier} in
 * {@code stls_core_providers_arqit_py.py}.
 *
 * <p>{@code notifyKey} is a Kotlin {@code suspend fun}, which compiles
 * to a Java method taking a trailing {@code Continuation} parameter —
 * a purely synchronous implementation (as here) can ignore it and
 * return {@code null} directly, the pattern the SDK's own example
 * ({@code CustomKeyNotifier.java}) uses.
 *
 * <p>Every key type is now forwarded to {@code sdkKeyManager}, not
 * just {@link KeyType#Bilocation} — found (and fixed here, diverging
 * from the Python original's {@code notify_key}, which has the same
 * gap) by comparing against a separate, previously-verified-working
 * real-cloud Java integration against the same Arqit account: with
 * only Bilocation keys ever reaching {@code sdkKeyManager}, the real
 * SDK's own receiver-side P2P handshake step has nothing to resolve a
 * P2P key's id against via {@code IKeyManager.getKey}, which
 * manifested as the receiver side replying with a zero-length message
 * during {@code agreeP2PKeyJavaCompat} — confirmed by direct
 * reproduction against the real cloud, 2026-12-10.
 *
 * <p>{@code keyStore} (the application-visible session-key FIFO, see
 * {@link KeySessionProviderArqit}), by contrast, still receives only
 * {@link KeyType#P2P} keys — the actual negotiated session keys — not
 * Bilocation, which stays purely internal to this negotiation (used
 * only via {@link #getCurrentBilocationKey()} to seed the next
 * {@code agreeP2PKeyJavaCompat} call). Mixing both types into the same
 * FIFO was tried and found to make
 * {@link InMemoryArqitKeyStore#waitForNewKey} unreliable under a real
 * cloud session's actual delivery pattern: all ~11 keys (1 Bilocation
 * + up to 10 P2P) arrive within well under a second, and that store
 * only ever tracks the single most-recently-added key, not a true
 * FIFO — a pre-existing limitation shared identically by the Python
 * original, not something introduced here. Keeping Bilocation out of
 * this FIFO entirely removes one source of churn in that burst; the
 * remaining churn across the (still many) P2P keys is why the real
 * handshake protocol's {@code hintKid} exists in the first place — see
 * {@link ArqitRealCloudEndToEndTest}.
 */
final class ArqitKeyNotifier implements IKeyNotifier {

    private final ArqitKeyStore keyStore;
    /** Non-null only for the receiver (server) role — see {@code notify_key}'s Python original. */
    private final IKeyManager sdkKeyManager;
    private volatile TypedKey lastBilocationKey;

    ArqitKeyNotifier(ArqitKeyStore keyStore, IKeyManager sdkKeyManager) {
        this.keyStore = keyStore;
        this.sdkKeyManager = sdkKeyManager;
    }

    @Override
    public Object notifyKey(TypedKey key, Continuation<? super Unit> continuation) {
        if (key.getType() == KeyType.Bilocation) {
            lastBilocationKey = key;
        } else if (key.getType() == KeyType.P2P) {
            keyStore.add(key.getId(), key.getKey());
        }
        if (sdkKeyManager != null) {
            sdkKeyManager.addKey(key);
        }
        return null;
    }

    @Override
    public TypedKey getCurrentBilocationKey() {
        return lastBilocationKey;
    }
}

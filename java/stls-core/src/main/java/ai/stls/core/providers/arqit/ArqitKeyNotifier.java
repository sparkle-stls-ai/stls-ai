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
            keyStore.add(key.getId(), key.getKey());
            if (sdkKeyManager != null) {
                sdkKeyManager.addKey(key);
            }
        }
        return null;
    }

    @Override
    public TypedKey getCurrentBilocationKey() {
        return lastBilocationKey;
    }
}

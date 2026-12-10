package ai.stls.core.providers.pqc;

import ai.stls.core.providers.KeySessionProvider;
import ai.stls.core.providers.KeySessionProviderType;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;

import java.util.concurrent.CompletableFuture;

/**
 * Port of KeySessionProviderPQC in python/stls-core and node/stls-core
 * (providers/pqc.ts).
 */
public final class KeySessionProviderPqc implements KeySessionProvider {

    private final KeySessionProviderType sessionType;
    private final PqcKeyStore keyStore;
    /** CLIENT only — null on a SERVER session. */
    private final byte[] x25519PrivateKeyBytes;
    /** CLIENT only — null on a SERVER session, destroyed once {@link #destroyPrivateKeyMaterial()} runs. */
    private MLKEMPrivateKeyParameters mlkemPrivateKey;
    private volatile String kid;

    public KeySessionProviderPqc(KeySessionProviderType sessionType, PqcKeyStore keyStore) {
        this(sessionType, keyStore, null, null);
    }

    public KeySessionProviderPqc(
            KeySessionProviderType sessionType,
            PqcKeyStore keyStore,
            byte[] x25519PrivateKeyBytes,
            MLKEMPrivateKeyParameters mlkemPrivateKey) {
        this.sessionType = sessionType;
        this.keyStore = keyStore;
        this.x25519PrivateKeyBytes = x25519PrivateKeyBytes;
        this.mlkemPrivateKey = mlkemPrivateKey;
    }

    @Override
    public KeySessionProviderType getSessionType() {
        return sessionType;
    }

    @Override
    public CompletableFuture<String> getSessionKeyIdentifier(String hintKid) {
        if (kid == null) {
            return CompletableFuture.failedFuture(new IllegalStateException(
                    "[KeySessionProviderPqc] kid not available — injectKey() or setSessionKeyIdentifier() has not been called yet"));
        }
        return CompletableFuture.completedFuture(kid);
    }

    @Override
    public void setSessionKeyIdentifier(String sessionKeyIdentifier) {
        this.kid = sessionKeyIdentifier;
    }

    @Override
    public CompletableFuture<byte[]> getSessionKeyData(String sessionKeyIdentifier) {
        byte[] key = keyStore.get(sessionKeyIdentifier);
        if (key == null) {
            return CompletableFuture.failedFuture(
                    new IllegalStateException("[KeySessionProviderPqc] key not found: kid=" + sessionKeyIdentifier));
        }
        return CompletableFuture.completedFuture(key);
    }

    /** Injects the key derived by {@code HandshakePqc.performPqcHandshake()} into the key store (server side). */
    public void injectKey(String kid, byte[] sessionKey) {
        keyStore.put(kid, sessionKey);
        this.kid = kid;
    }

    @Override
    public String getPeerIdentity() {
        return null;
    }

    /**
     * Derives the shared session key from this CLIENT session's own
     * ephemeral KEM private material (never exposed outside this class)
     * and the server's public contribution from its handshake response.
     * Takes already-decoded raw bytes (not the PqcHandshakeResponse DTO
     * itself) so this class has no dependency on
     * ai.stls.core.handshake — that package already depends on this one
     * for the primitives, and a two-way dependency would be circular.
     */
    public byte[] deriveSessionKey(byte[] serverX25519PublicKeyBytes, byte[] mlkemCiphertext, byte[] nonce) {
        if (x25519PrivateKeyBytes == null || mlkemPrivateKey == null) {
            throw new IllegalStateException(
                    "[KeySessionProviderPqc] deriveSessionKey() requires a CLIENT session with KEM private material (server session?)");
        }
        byte[] x25519Secret = PqcCrypto.x25519Exchange(x25519PrivateKeyBytes, serverX25519PublicKeyBytes);
        byte[] mlkemSecret = PqcCrypto.mlkemDecap(mlkemPrivateKey, mlkemCiphertext);
        return PqcCrypto.deriveHybridKey(x25519Secret, mlkemSecret, nonce);
    }

    /** Best-effort destruction of this session's own KEM private key material. */
    public void destroyPrivateKeyMaterial() {
        if (x25519PrivateKeyBytes != null) {
            java.util.Arrays.fill(x25519PrivateKeyBytes, (byte) 0);
        }
        if (mlkemPrivateKey != null) {
            mlkemPrivateKey.destroy();
            mlkemPrivateKey = null;
        }
    }
}

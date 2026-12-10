package ai.stls.core.providers.pqc;

import ai.stls.core.providers.KeyProviderClient;
import ai.stls.core.providers.KeySessionProvider;
import ai.stls.core.providers.KeySessionProviderType;

import java.util.concurrent.CompletableFuture;

/** Port of KeyProviderClientPQC in python/stls-core and node/stls-core (providers/pqc.ts). */
public final class KeyProviderClientPqc implements KeyProviderClient {

    private final PqcKeyStore keyStore = new PqcKeyStore();
    private KeySessionProviderPqc session;
    private byte[] x25519PublicKeyBytes;
    private byte[] mlkemPublicKeyBytes;

    @Override
    public CompletableFuture<Void> start() {
        PqcCrypto.X25519KeyPair x25519KeyPair = PqcCrypto.x25519GenerateKeypair();
        PqcCrypto.MlkemKeyPair mlkemKeyPair = PqcCrypto.mlkemGenerateKeypair();

        this.x25519PublicKeyBytes = x25519KeyPair.publicKey();
        this.mlkemPublicKeyBytes = mlkemKeyPair.publicKey();

        this.session = new KeySessionProviderPqc(
                KeySessionProviderType.CLIENT, keyStore, x25519KeyPair.privateKey(), mlkemKeyPair.privateKey());
        return CompletableFuture.completedFuture(null);
    }

    @Override
    public KeySessionProvider createProviderSession() {
        if (session == null) {
            throw new IllegalStateException("[KeyProviderClientPqc] start() has not been called yet");
        }
        return session;
    }

    @Override
    public CompletableFuture<Void> stop() {
        if (session != null) {
            session.destroyPrivateKeyMaterial();
        }
        return CompletableFuture.completedFuture(null);
    }

    public byte[] x25519PublicKey() {
        if (x25519PublicKeyBytes == null) {
            throw new IllegalStateException("[KeyProviderClientPqc] start() has not been called yet");
        }
        return x25519PublicKeyBytes;
    }

    public byte[] mlkemPublicKey() {
        if (mlkemPublicKeyBytes == null) {
            throw new IllegalStateException("[KeyProviderClientPqc] start() has not been called yet");
        }
        return mlkemPublicKeyBytes;
    }
}

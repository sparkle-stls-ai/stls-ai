package ai.stls.core.providers.pqc;

import ai.stls.core.crypto.Hkdf;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator;
import org.bouncycastle.crypto.kems.MLKEMExtractor;
import org.bouncycastle.crypto.kems.MLKEMGenerator;
import org.bouncycastle.crypto.params.MLKEMKeyGenerationParameters;
import org.bouncycastle.crypto.params.MLKEMParameters;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters;
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.X25519PublicKeyParameters;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

/**
 * Hybrid X25519 + ML-KEM-768 (NIST FIPS 203) key agreement, derived
 * locally on every handshake — no external service (unlike the Arqit
 * provider).
 *
 * Port of python/stls-core's providers/stls_core_providers_pqc.py and
 * node/stls-core's providers/pqc.ts, backed by BouncyCastle
 * ({@code org.bouncycastle.crypto.params.MLKEM*}/{@code kems.MLKEM*}) in
 * place of liboqs-python / @noble/post-quantum.
 *
 * <b>One deliberate API difference from Python/Node:</b> there, the
 * ML-KEM secret key is just a {@code bytes}/{@code Buffer}, passed
 * around freely. Here it is kept as the live BouncyCastle
 * {@link MLKEMPrivateKeyParameters} object, never serialized to raw
 * bytes: BC's raw encoding isn't trivially reconstructable back into
 * that structured type (no public "from these exact raw bytes" factory
 * for it, unlike X25519's genuinely raw, fixed-size keys — those ARE
 * kept as {@code byte[]} here, matching Python/Node exactly). Since the
 * key is generated and consumed in the same JVM process and never
 * meant to cross a boundary, keeping the live object is simpler than a
 * lossy round trip and loses nothing.
 *
 * Not cross-language verified (unlike {@code ai.stls.core.crypto}, which
 * is interop-tested against Python/Node vectors for {@code base}): no
 * real liboqs-python / @noble/post-quantum vectors are exercised here
 * yet. ML-KEM-768 and X25519 are both standardized (FIPS 203, RFC 7748)
 * so the three implementations should agree at the protocol level
 * (public key / ciphertext / shared secret), but that has not been
 * checked against real cross-language fixtures the way the base
 * provider has.
 */
public final class PqcCrypto {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final byte[] DEFAULT_INFO = "stls-pqc-hybrid-v1".getBytes(StandardCharsets.UTF_8);
    private static final int DEFAULT_LENGTH = 32;

    private PqcCrypto() {
    }

    public record MlkemKeyPair(byte[] publicKey, MLKEMPrivateKeyParameters privateKey) {
    }

    public record MlkemEncapsulation(byte[] ciphertext, byte[] sharedSecret) {
    }

    public record X25519KeyPair(byte[] privateKey, byte[] publicKey) {
    }

    public static MlkemKeyPair mlkemGenerateKeypair() {
        MLKEMKeyPairGenerator generator = new MLKEMKeyPairGenerator();
        generator.init(new MLKEMKeyGenerationParameters(RANDOM, MLKEMParameters.ml_kem_768));
        AsymmetricCipherKeyPair keyPair = generator.generateKeyPair();

        MLKEMPublicKeyParameters publicKey = (MLKEMPublicKeyParameters) keyPair.getPublic();
        MLKEMPrivateKeyParameters privateKey = (MLKEMPrivateKeyParameters) keyPair.getPrivate();
        return new MlkemKeyPair(publicKey.getEncoded(), privateKey);
    }

    public static MlkemEncapsulation mlkemEncap(byte[] peerMlkemPublicKeyBytes) {
        MLKEMPublicKeyParameters peerPublicKey =
                new MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, peerMlkemPublicKeyBytes);
        SecretWithEncapsulation encapsulated = new MLKEMGenerator(RANDOM).generateEncapsulated(peerPublicKey);
        return new MlkemEncapsulation(encapsulated.getEncapsulation(), encapsulated.getSecret());
    }

    public static byte[] mlkemDecap(MLKEMPrivateKeyParameters privateKey, byte[] ciphertext) {
        return new MLKEMExtractor(privateKey).extractSecret(ciphertext);
    }

    public static X25519KeyPair x25519GenerateKeypair() {
        X25519PrivateKeyParameters privateKey = new X25519PrivateKeyParameters(RANDOM);
        X25519PublicKeyParameters publicKey = privateKey.generatePublicKey();
        return new X25519KeyPair(privateKey.getEncoded(), publicKey.getEncoded());
    }

    public static byte[] x25519Exchange(byte[] privateKeyBytes, byte[] peerPublicKeyBytes) {
        X25519PrivateKeyParameters privateKey = new X25519PrivateKeyParameters(privateKeyBytes);
        X25519PublicKeyParameters peerPublicKey = new X25519PublicKeyParameters(peerPublicKeyBytes);

        byte[] secret = new byte[X25519PrivateKeyParameters.SECRET_SIZE];
        privateKey.generateSecret(peerPublicKey, secret, 0);
        return secret;
    }

    public static byte[] deriveHybridKey(byte[] x25519Secret, byte[] mlkemSecret, byte[] nonce) {
        return deriveHybridKey(x25519Secret, mlkemSecret, nonce, DEFAULT_INFO, DEFAULT_LENGTH);
    }

    /**
     * Derives the final session_key from the two shared secrets via full
     * HKDF-SHA256 (Extract + Expand, RFC 5869) — unlike the AES/HMAC keys
     * derived by {@link ai.stls.core.crypto.StlsTransport}, which use
     * Expand only (see {@link Hkdf}'s class Javadoc for why both exist).
     */
    public static byte[] deriveHybridKey(byte[] x25519Secret, byte[] mlkemSecret, byte[] nonce, byte[] info, int length) {
        byte[] ikm = new byte[x25519Secret.length + mlkemSecret.length];
        System.arraycopy(x25519Secret, 0, ikm, 0, x25519Secret.length);
        System.arraycopy(mlkemSecret, 0, ikm, x25519Secret.length, mlkemSecret.length);

        byte[] prk = Hkdf.extract(nonce, ikm);
        return Hkdf.expand(prk, info, length);
    }
}

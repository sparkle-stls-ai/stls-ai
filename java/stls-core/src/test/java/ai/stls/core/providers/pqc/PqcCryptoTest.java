package ai.stls.core.providers.pqc;

import org.junit.jupiter.api.Test;

import java.security.SecureRandom;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

/**
 * Unit coverage for the BouncyCastle-backed hybrid KEM primitives. No
 * dedicated unit test exists for providers/pqc.ts in node/stls-core
 * (only cross-language interop scripts against real liboqs-python) —
 * this is new coverage, not a mirror of an existing Python/Node test
 * file, since this Java implementation isn't cross-language verified
 * yet either (see PqcCrypto's class Javadoc).
 */
class PqcCryptoTest {

    private static final SecureRandom RANDOM = new SecureRandom();

    @Test
    void mlkemKeypairSizes() {
        PqcCrypto.MlkemKeyPair keyPair = PqcCrypto.mlkemGenerateKeypair();
        assertEquals(1184, keyPair.publicKey().length); // ML-KEM-768 encapsulation key
    }

    @Test
    void mlkemEncapDecapAgree() {
        PqcCrypto.MlkemKeyPair keyPair = PqcCrypto.mlkemGenerateKeypair();
        PqcCrypto.MlkemEncapsulation encapsulation = PqcCrypto.mlkemEncap(keyPair.publicKey());
        byte[] decapsulated = PqcCrypto.mlkemDecap(keyPair.privateKey(), encapsulation.ciphertext());

        assertArrayEquals(encapsulation.sharedSecret(), decapsulated);
        assertEquals(32, encapsulation.sharedSecret().length);
    }

    @Test
    void mlkemDecapWithWrongKeyDisagrees() {
        PqcCrypto.MlkemKeyPair keyPairA = PqcCrypto.mlkemGenerateKeypair();
        PqcCrypto.MlkemKeyPair keyPairB = PqcCrypto.mlkemGenerateKeypair();
        PqcCrypto.MlkemEncapsulation encapsulation = PqcCrypto.mlkemEncap(keyPairA.publicKey());

        byte[] decapsulatedWithWrongKey = PqcCrypto.mlkemDecap(keyPairB.privateKey(), encapsulation.ciphertext());
        // ML-KEM is IND-CCA2: decapsulating with the wrong key does not
        // throw, it implicitly rejects by returning an unrelated secret.
        assertFalse(java.util.Arrays.equals(encapsulation.sharedSecret(), decapsulatedWithWrongKey));
    }

    @Test
    void x25519KeypairSize() {
        PqcCrypto.X25519KeyPair keyPair = PqcCrypto.x25519GenerateKeypair();
        assertEquals(32, keyPair.privateKey().length);
        assertEquals(32, keyPair.publicKey().length);
    }

    @Test
    void x25519ExchangeAgreesBothSides() {
        PqcCrypto.X25519KeyPair a = PqcCrypto.x25519GenerateKeypair();
        PqcCrypto.X25519KeyPair b = PqcCrypto.x25519GenerateKeypair();

        byte[] secretFromA = PqcCrypto.x25519Exchange(a.privateKey(), b.publicKey());
        byte[] secretFromB = PqcCrypto.x25519Exchange(b.privateKey(), a.publicKey());

        assertArrayEquals(secretFromA, secretFromB);
        assertEquals(32, secretFromA.length);
    }

    @Test
    void deriveHybridKeyIsDeterministicGivenSameInputs() {
        byte[] x25519Secret = randomBytes(32);
        byte[] mlkemSecret = randomBytes(32);
        byte[] nonce = randomBytes(32);

        byte[] key1 = PqcCrypto.deriveHybridKey(x25519Secret, mlkemSecret, nonce);
        byte[] key2 = PqcCrypto.deriveHybridKey(x25519Secret, mlkemSecret, nonce);

        assertArrayEquals(key1, key2);
        assertEquals(32, key1.length);
    }

    @Test
    void deriveHybridKeyDiffersOnDifferentNonce() {
        byte[] x25519Secret = randomBytes(32);
        byte[] mlkemSecret = randomBytes(32);

        byte[] key1 = PqcCrypto.deriveHybridKey(x25519Secret, mlkemSecret, randomBytes(32));
        byte[] key2 = PqcCrypto.deriveHybridKey(x25519Secret, mlkemSecret, randomBytes(32));

        assertNotEquals(bytesToHex(key1), bytesToHex(key2));
    }

    @Test
    void fullHybridHandshakeBothSidesDeriveTheSameKey() {
        // Client side: generates both keypairs.
        PqcCrypto.X25519KeyPair clientX25519 = PqcCrypto.x25519GenerateKeypair();
        PqcCrypto.MlkemKeyPair clientMlkem = PqcCrypto.mlkemGenerateKeypair();
        byte[] nonce = randomBytes(32);

        // Server side: ephemeral X25519 keypair + ML-KEM encapsulation against the client's public key.
        PqcCrypto.X25519KeyPair serverX25519 = PqcCrypto.x25519GenerateKeypair();
        byte[] serverX25519Secret = PqcCrypto.x25519Exchange(serverX25519.privateKey(), clientX25519.publicKey());
        PqcCrypto.MlkemEncapsulation encapsulation = PqcCrypto.mlkemEncap(clientMlkem.publicKey());
        byte[] serverSessionKey = PqcCrypto.deriveHybridKey(serverX25519Secret, encapsulation.sharedSecret(), nonce);

        // Client side: X25519 exchange against the server's ephemeral public key + ML-KEM decapsulation.
        byte[] clientX25519Secret = PqcCrypto.x25519Exchange(clientX25519.privateKey(), serverX25519.publicKey());
        byte[] clientMlkemSecret = PqcCrypto.mlkemDecap(clientMlkem.privateKey(), encapsulation.ciphertext());
        byte[] clientSessionKey = PqcCrypto.deriveHybridKey(clientX25519Secret, clientMlkemSecret, nonce);

        assertArrayEquals(serverSessionKey, clientSessionKey);
    }

    private static byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}

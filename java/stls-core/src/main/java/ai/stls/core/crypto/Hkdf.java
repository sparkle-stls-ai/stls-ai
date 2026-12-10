package ai.stls.core.crypto;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * HKDF (RFC 5869), SHA-256 throughout.
 *
 * {@link #expand} (§2.3, PRK passed in directly, no extract step) is
 * hand-rolled rather than using any general-purpose HKDF: it must stay
 * byte-compatible with python/stls-core's HKDFExpand (pyca/cryptography)
 * and node/stls-core's hkdfExpand (crypto.ts), neither of which extracts
 * either — this is what {@link StlsTransport} and {@link HandshakeProof}
 * use, since their input is already a uniformly-random session key, not
 * raw keying material that needs the extract step first.
 *
 * {@link #extract} (§2.2) is the other half, added for
 * ai.stls.core.providers.pqc's {@code deriveHybridKey} — full HKDF
 * (extract+expand) over the hybrid KEM's two raw shared secrets, which
 * are NOT uniformly random on their own and do need it. Must stay
 * byte-compatible with Python's {@code cryptography.hazmat...HKDF}
 * (full HKDF, not {@code HKDFExpand}) and Node's {@code hkdfSync}.
 */
public final class Hkdf {

    private static final int HASH_LEN = 32; // SHA-256

    private Hkdf() {
    }

    /** HKDF-Extract (RFC 5869 §2.2): PRK = HMAC-Hash(salt, IKM). */
    public static byte[] extract(byte[] salt, byte[] ikm) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(salt, "HmacSHA256"));
            return mac.doFinal(ikm);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 not available", e);
        }
    }

    public static byte[] expand(byte[] prk, byte[] info, int length) {
        int n = (int) Math.ceil(length / (double) HASH_LEN);
        if (n > 255) {
            throw new IllegalArgumentException("Hkdf.expand: requested length is too large");
        }

        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            SecretKeySpec keySpec = new SecretKeySpec(prk, "HmacSHA256");

            byte[] previousBlock = new byte[0];
            byte[] output = new byte[n * HASH_LEN];
            for (int i = 1; i <= n; i++) {
                mac.init(keySpec);
                mac.update(previousBlock);
                mac.update(info);
                mac.update((byte) i);
                previousBlock = mac.doFinal();
                System.arraycopy(previousBlock, 0, output, (i - 1) * HASH_LEN, HASH_LEN);
            }

            return Arrays.copyOf(output, length);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 not available", e);
        }
    }
}

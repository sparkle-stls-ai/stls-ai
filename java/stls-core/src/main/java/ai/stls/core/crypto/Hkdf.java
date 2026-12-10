package ai.stls.core.crypto;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/**
 * HKDF-Expand (RFC 5869 §2.3) — PRK passed in directly, no extract step.
 *
 * Hand-rolled rather than any general-purpose HKDF (which typically
 * bundles an extract step): must stay byte-compatible with
 * python/stls-core's HKDFExpand (pyca/cryptography) and node/stls-core's
 * hkdfExpand (crypto.ts), neither of which extracts either.
 */
public final class Hkdf {

    private static final int HASH_LEN = 32; // SHA-256

    private Hkdf() {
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

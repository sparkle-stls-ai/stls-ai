package ai.stls.core.atrest;

import ai.stls.core.crypto.Hkdf;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

import static ai.stls.core.StlsCoreConstants.ENV_CORE_ATREST_KEY;

/**
 * Encryption-at-rest for values stls-core persists outside the process
 * (today: {@code RedisSessionCache}'s payload — see issue #20). Port of
 * python/stls-core's stls_core_atrest.py and node/stls-core's atrest.ts.
 *
 * Wraps a single value with AES-256-GCM under a key derived (via the
 * same expand-only {@link Hkdf#expand}, for byte-compatibility with the
 * Python/Node ports) from a locally-held wrapping key (KEK) plus a
 * per-component domain-separation label.
 *
 * Opt-in: if the KEK env var is unset, {@link #fromEnv} returns
 * {@code null} and callers fall back to storing the value in the clear
 * (logging a warning). If the env var IS set but malformed,
 * {@link #fromEnv} throws — a misconfigured KEK should fail loudly,
 * unlike an absent one.
 */
public final class AtRestCipher {

    // Fixed AAD, shared with the Python/Node ports — see their own docstrings.
    private static final byte[] AAD = "stls-core/at-rest/v1".getBytes(StandardCharsets.UTF_8);
    private static final int KEK_LENGTH = 32;
    private static final int NONCE_LENGTH = 12; // 96-bit, standard for AES-GCM
    private static final int TAG_LENGTH_BITS = 128; // 128-bit GCM tag
    private static final int TAG_LENGTH_BYTES = TAG_LENGTH_BITS / 8;

    private static final SecureRandom RANDOM = new SecureRandom();

    private final byte[] aesKey;

    /**
     * @param kek   the wrapping key, exactly 32 bytes.
     * @param label domain-separation label (e.g. "stls-core/session-cache")
     *              so the same KEK can be reused across independently
     *              sealed stores.
     */
    public AtRestCipher(byte[] kek, String label) {
        if (kek.length != KEK_LENGTH) {
            throw new IllegalArgumentException("AtRestCipher: kek must be " + KEK_LENGTH + " bytes, got " + kek.length);
        }
        this.aesKey = Hkdf.expand(kek, label.getBytes(StandardCharsets.UTF_8), KEK_LENGTH);
    }

    /**
     * Builds an AtRestCipher from a base64-encoded 32-byte KEK read from
     * {@code STLS_CORE_ATREST_KEY} (or {@code varName} if given).
     *
     * Returns {@code null} if the env var is unset (caller decides the
     * plaintext-fallback-with-warning behavior from that).
     *
     * @throws IllegalArgumentException if the env var is set but isn't
     *   valid base64, or doesn't decode to exactly 32 bytes.
     */
    public static AtRestCipher fromEnv(String label, String varName) {
        String raw = System.getenv(varName);
        if (raw == null || raw.isEmpty()) {
            return null;
        }

        byte[] kek;
        try {
            kek = Base64.getDecoder().decode(raw);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(varName + " is not valid base64: " + e.getMessage(), e);
        }
        if (kek.length != KEK_LENGTH) {
            throw new IllegalArgumentException(
                    varName + " decodes to " + kek.length + " bytes, expected " + KEK_LENGTH +
                            " (must be base64-encoded " + KEK_LENGTH + " random bytes, e.g. " +
                            "`openssl rand -base64 " + KEK_LENGTH + "`)");
        }

        return new AtRestCipher(kek, label);
    }

    public static AtRestCipher fromEnv(String label) {
        return fromEnv(label, ENV_CORE_ATREST_KEY);
    }

    /**
     * Encrypts plaintext with AES-256-GCM under a fresh random nonce.
     *
     * @return nonce (12 bytes) || ciphertext || GCM tag (16 bytes) — same
     *   layout as the Python/Node ports' {@code seal()}.
     */
    public byte[] seal(byte[] plaintext) {
        byte[] nonce = new byte[NONCE_LENGTH];
        RANDOM.nextBytes(nonce);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(aesKey, "AES"),
                    new GCMParameterSpec(TAG_LENGTH_BITS, nonce));
            cipher.updateAAD(AAD);
            byte[] sealed = cipher.doFinal(plaintext); // ciphertext || tag

            byte[] out = new byte[NONCE_LENGTH + sealed.length];
            System.arraycopy(nonce, 0, out, 0, NONCE_LENGTH);
            System.arraycopy(sealed, 0, out, NONCE_LENGTH, sealed.length);
            return out;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AtRestCipher.seal: AES-GCM encryption failed: " + e.getMessage(), e);
        }
    }

    /**
     * Decrypts a blob produced by {@link #seal} (Java, Node or Python port).
     *
     * @throws IllegalArgumentException if the blob is too short.
     * @throws IllegalStateException    if the tag is invalid or the data
     *   is otherwise corrupted/tampered with.
     */
    public byte[] open(byte[] blob) {
        if (blob.length < NONCE_LENGTH + TAG_LENGTH_BYTES) {
            throw new IllegalArgumentException("AtRestCipher.open: blob too short (" + blob.length + " bytes)");
        }
        byte[] nonce = Arrays.copyOfRange(blob, 0, NONCE_LENGTH);
        byte[] sealed = Arrays.copyOfRange(blob, NONCE_LENGTH, blob.length); // ciphertext || tag

        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(aesKey, "AES"),
                    new GCMParameterSpec(TAG_LENGTH_BITS, nonce));
            cipher.updateAAD(AAD);
            return cipher.doFinal(sealed);
        } catch (AEADBadTagException e) {
            throw new IllegalStateException(
                    "AtRestCipher.open: AES-GCM decryption failed — invalid tag or corrupted data: " + e.getMessage(), e);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AtRestCipher.open: AES-GCM decryption failed: " + e.getMessage(), e);
        }
    }
}

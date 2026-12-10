package ai.stls.core.auth;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.HexFormat;

/**
 * Cryptographic utilities for API keys. Port of the free functions in
 * python/stls-core's and node/stls-core's auth/models.ts
 * ({@code hashKey}, {@code constantTimeEqual}, {@code generateApiKey}).
 */
public final class ApiKeyCrypto {

    private static final SecureRandom RANDOM = new SecureRandom();

    private ApiKeyCrypto() {
    }

    /** SHA-256 hex digest of the raw API key value. The only function that sees the plaintext. */
    public static String hashKey(String rawKey) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(rawKey.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e); // SHA-256 is guaranteed available on every JDK
        }
    }

    /** Timing-safe comparison between two strings. Prevents timing attacks on validation. */
    public static boolean constantTimeEqual(String a, String b) {
        byte[] bufA = a.getBytes(StandardCharsets.UTF_8);
        byte[] bufB = b.getBytes(StandardCharsets.UTF_8);
        if (bufA.length != bufB.length) {
            return false;
        }
        return MessageDigest.isEqual(bufA, bufB);
    }

    /** [rawKey, keyId] — the plaintext to hand to the client, and the keyId (SHA-256) to persist. */
    public record GeneratedApiKey(String rawKey, String keyId) {
    }

    /** Generates a new, secure API key. Format: {@code "{prefix}_{32 random hex bytes}"} (256 bits). */
    public static GeneratedApiKey generateApiKey(String prefix) {
        byte[] random = new byte[32];
        RANDOM.nextBytes(random);
        String rawKey = prefix + "_" + HexFormat.of().formatHex(random);
        return new GeneratedApiKey(rawKey, hashKey(rawKey));
    }

    public static GeneratedApiKey generateApiKey() {
        return generateApiKey("stls");
    }
}

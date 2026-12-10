package ai.stls.core.crypto;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Map;

import static ai.stls.core.StlsCoreConstants.HKDF_INFO_AES;
import static ai.stls.core.StlsCoreConstants.HKDF_INFO_AES_C2S;
import static ai.stls.core.StlsCoreConstants.HKDF_INFO_AES_S2C;
import static ai.stls.core.StlsCoreConstants.HKDF_INFO_HMAC;
import static ai.stls.core.StlsCoreConstants.HKDF_INFO_HMAC_C2S;
import static ai.stls.core.StlsCoreConstants.HKDF_INFO_HMAC_S2C;
import static ai.stls.core.StlsCoreConstants.STLS_VERSION;

/**
 * STLS transport: encrypts and decrypts arbitrary payloads. Protocol-
 * agnostic. Stateless after construction — safe for concurrent calls.
 *
 * Direction ({@code direction} ctor arg, optional): by default (null)
 * both peers derive a single AES/HMAC key pair used for both
 * {@link #encrypt} and {@link #decrypt} — the mode used by stls-mcp
 * today, where the same transport object serves both directions of one
 * session. Passing {@link StlsDirection#C2S} or {@link StlsDirection#S2C}
 * instead derives four keys and splits them per direction, so the two
 * directions of a session never share key material; the two peers must
 * agree out of band on who is "c2s" and who is "s2c".
 *
 * 1:1 port of python/stls-core's StlsTransport
 * (stls_core_crypto.py) and node/stls-core's StlsTransport (crypto.ts) —
 * same AES-256-GCM + HMAC-SHA256 envelope, same HKDF-Expand key
 * derivation, byte-for-byte wire-compatible.
 */
public final class StlsTransport {

    private static final int IV_LENGTH = 12; // 96-bit, AES-GCM
    private static final int TAG_LENGTH_BITS = 128;
    private static final int TAG_LENGTH_BYTES = TAG_LENGTH_BITS / 8;

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final ObjectMapper JSON = new ObjectMapper();

    private final byte[] encAesKey;
    private final byte[] decAesKey;
    private final byte[] encHmacKey;
    private final byte[] decHmacKey;
    private final String sessionId;
    private final StlsDirection direction;

    public StlsTransport(byte[] sessionKey, String sessionId) {
        this(sessionKey, sessionId, null);
    }

    public StlsTransport(byte[] sessionKey, String sessionId, StlsDirection direction) {
        this(deriveKeys(sessionKey, direction), sessionId, direction);
    }

    /**
     * Reconstructs a StlsTransport from already-derived keys (e.g. as
     * returned by {@link #deriveKeys}), bypassing HKDF derivation from a
     * raw session key. See issue #20.
     */
    public StlsTransport(DerivedKeys derived, String sessionId, StlsDirection direction) {
        this.sessionId = sessionId;
        this.direction = direction;
        this.encAesKey = derived.encAesKey();
        this.decAesKey = derived.decAesKey();
        this.encHmacKey = derived.encHmacKey();
        this.decHmacKey = derived.decHmacKey();
    }

    public static StlsTransport fromDerivedKeys(DerivedKeys keys, String sessionId, StlsDirection direction) {
        return new StlsTransport(keys, sessionId, direction);
    }

    public static StlsTransport fromDerivedKeys(DerivedKeys keys, String sessionId) {
        return new StlsTransport(keys, sessionId, null);
    }

    public static DerivedKeys deriveKeys(byte[] sessionKey) {
        return deriveKeys(sessionKey, null);
    }

    /**
     * Derives the four AES/HMAC keys from a raw session key via
     * HKDF-Expand, without building a full StlsTransport.
     *
     * Exposed so a caller can derive once, discard the raw session key,
     * and persist/transport only the derived keys — reconstructing the
     * transport later via {@link #fromDerivedKeys}. See issue #20.
     */
    public static DerivedKeys deriveKeys(byte[] sessionKey, StlsDirection direction) {
        if (direction == null) {
            byte[] aesKey = Hkdf.expand(sessionKey, HKDF_INFO_AES, 32);
            byte[] hmacKey = Hkdf.expand(sessionKey, HKDF_INFO_HMAC, 32);
            return new DerivedKeys(aesKey, aesKey, hmacKey, hmacKey);
        }

        byte[] aesC2s = Hkdf.expand(sessionKey, HKDF_INFO_AES_C2S, 32);
        byte[] aesS2c = Hkdf.expand(sessionKey, HKDF_INFO_AES_S2C, 32);
        byte[] hmacC2s = Hkdf.expand(sessionKey, HKDF_INFO_HMAC_C2S, 32);
        byte[] hmacS2c = Hkdf.expand(sessionKey, HKDF_INFO_HMAC_S2C, 32);

        if (direction == StlsDirection.C2S) {
            return new DerivedKeys(aesC2s, aesS2c, hmacC2s, hmacS2c);
        }
        return new DerivedKeys(aesS2c, aesC2s, hmacS2c, hmacC2s);
    }

    public String sessionId() {
        return sessionId;
    }

    public StlsDirection direction() {
        return direction;
    }

    public StlsEnvelope encrypt(byte[] plaintext) {
        byte[] iv = new byte[IV_LENGTH];
        RANDOM.nextBytes(iv);
        byte[] aad = buildAad(STLS_VERSION, sessionId);

        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(encAesKey, "AES"),
                    new GCMParameterSpec(TAG_LENGTH_BITS, iv));
            cipher.updateAAD(aad);
            // Java's GCM Cipher returns ciphertext||tag concatenated from
            // doFinal(); Node (and Python) keep them separate (getAuthTag()
            // / encryptor.tag), so the wire format below splits them back
            // apart to stay byte-compatible.
            byte[] ciphertextAndTag = cipher.doFinal(plaintext);

            int ciphertextLength = ciphertextAndTag.length - TAG_LENGTH_BYTES;
            byte[] ciphertext = new byte[ciphertextLength];
            byte[] tag = new byte[TAG_LENGTH_BYTES];
            System.arraycopy(ciphertextAndTag, 0, ciphertext, 0, ciphertextLength);
            System.arraycopy(ciphertextAndTag, ciphertextLength, tag, 0, TAG_LENGTH_BYTES);

            byte[] mac = computeMac(encHmacKey, aad, iv, ciphertext, tag);
            return new StlsEnvelope(sessionId, iv, ciphertext, tag, mac, STLS_VERSION);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES-GCM encryption failed", e);
        }
    }

    public byte[] decrypt(StlsEnvelope envelope) {
        if (!envelope.version().equals(STLS_VERSION)) {
            throw new IllegalArgumentException(
                    "Unsupported envelope version: " + envelope.version() + " (expected " + STLS_VERSION + ")");
        }
        if (!envelope.sessionId().equals(sessionId)) {
            throw new IllegalArgumentException(
                    "Session ID mismatch: expected " + sessionId + ", got " + envelope.sessionId());
        }

        byte[] aad = buildAad(envelope.version(), envelope.sessionId());
        byte[] expectedMac = computeMac(decHmacKey, aad, envelope.iv(), envelope.ciphertext(), envelope.tag());
        if (!constantTimeEqual(expectedMac, envelope.mac())) {
            throw new IllegalArgumentException("MAC verification failed — message integrity compromised");
        }

        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(decAesKey, "AES"),
                    new GCMParameterSpec(TAG_LENGTH_BITS, envelope.iv()));
            cipher.updateAAD(aad);

            byte[] ciphertext = envelope.ciphertext();
            byte[] tag = envelope.tag();
            byte[] ciphertextAndTag = new byte[ciphertext.length + tag.length];
            System.arraycopy(ciphertext, 0, ciphertextAndTag, 0, ciphertext.length);
            System.arraycopy(tag, 0, ciphertextAndTag, ciphertext.length, tag.length);

            return cipher.doFinal(ciphertextAndTag);
        } catch (AEADBadTagException e) {
            throw new IllegalArgumentException("AES-GCM decryption failed — invalid tag or corrupted data", e);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES-GCM decryption failed", e);
        }
    }

    public Map<String, String> encryptJson(Object payload) {
        try {
            byte[] plaintext = JSON.writeValueAsBytes(payload);
            return encrypt(plaintext).toDict();
        } catch (JsonProcessingException e) {
            throw new IllegalArgumentException("Unable to serialize payload to JSON", e);
        }
    }

    public Object decryptJson(Map<String, String> envelopeDict) {
        StlsEnvelope envelope = StlsEnvelope.fromDict(envelopeDict);
        byte[] plaintext = decrypt(envelope);
        try {
            return JSON.readValue(plaintext, Object.class);
        } catch (IOException e) {
            throw new IllegalArgumentException("Unable to parse decrypted JSON payload", e);
        }
    }

    private static byte[] computeMac(byte[] hmacKey, byte[] aad, byte[] iv, byte[] ciphertext, byte[] tag) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(hmacKey, "HmacSHA256"));
            mac.update(aad);
            mac.update(iv);
            mac.update(ciphertext);
            mac.update(tag);
            return mac.doFinal();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 not available", e);
        }
    }

    /**
     * Self-delimiting AAD from (version, session_id) — length-prefixed
     * fields so no two distinct (version, session_id) pairs ever
     * concatenate to the same bytes. Must stay byte-compatible with the
     * Python/Node counterparts (StlsTransport._build_aad / buildAad).
     */
    private static byte[] buildAad(String version, String sessionId) {
        byte[] versionBytes = version.getBytes(StandardCharsets.UTF_8);
        byte[] sessionIdBytes = sessionId.getBytes(StandardCharsets.UTF_8);

        ByteBuffer buffer = ByteBuffer.allocate(1 + versionBytes.length + 2 + sessionIdBytes.length);
        buffer.put((byte) versionBytes.length);
        buffer.put(versionBytes);
        buffer.putShort((short) sessionIdBytes.length);
        buffer.put(sessionIdBytes);
        return buffer.array();
    }

    private static boolean constantTimeEqual(byte[] a, byte[] b) {
        if (a.length != b.length) {
            return false;
        }
        return MessageDigest.isEqual(a, b);
    }
}

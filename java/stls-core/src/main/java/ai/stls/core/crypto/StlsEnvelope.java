package ai.stls.core.crypto;

import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

import static ai.stls.core.StlsCoreConstants.ENVELOPE_CIPHERTEXT;
import static ai.stls.core.StlsCoreConstants.ENVELOPE_IV;
import static ai.stls.core.StlsCoreConstants.ENVELOPE_MAC;
import static ai.stls.core.StlsCoreConstants.ENVELOPE_SESSION_ID;
import static ai.stls.core.StlsCoreConstants.ENVELOPE_TAG;
import static ai.stls.core.StlsCoreConstants.ENVELOPE_VERSION;
import static ai.stls.core.StlsCoreConstants.STLS_VERSION;

/**
 * Wire format:
 * <pre>{@code
 * {
 *   "version":    "1.0",
 *   "session_id": "<uuid>",
 *   "iv":         "<base64 96-bit>",
 *   "ciphertext": "<base64>",
 *   "tag":        "<base64 128-bit GCM tag>",
 *   "mac":        "<base64 SHA-256 HMAC>"
 * }
 * }</pre>
 *
 * Port of StlsEnvelope in python/stls-core (stls_core_crypto.py) and
 * node/stls-core (crypto.ts).
 */
public final class StlsEnvelope {

    private final String sessionId;
    private final byte[] iv;
    private final byte[] ciphertext;
    private final byte[] tag;
    private final byte[] mac;
    private final String version;

    public StlsEnvelope(String sessionId, byte[] iv, byte[] ciphertext, byte[] tag, byte[] mac) {
        this(sessionId, iv, ciphertext, tag, mac, STLS_VERSION);
    }

    public StlsEnvelope(String sessionId, byte[] iv, byte[] ciphertext, byte[] tag, byte[] mac, String version) {
        this.sessionId = Objects.requireNonNull(sessionId, "sessionId");
        this.iv = Objects.requireNonNull(iv, "iv");
        this.ciphertext = Objects.requireNonNull(ciphertext, "ciphertext");
        this.tag = Objects.requireNonNull(tag, "tag");
        this.mac = Objects.requireNonNull(mac, "mac");
        this.version = Objects.requireNonNull(version, "version");
    }

    public String sessionId() {
        return sessionId;
    }

    public byte[] iv() {
        return iv;
    }

    public byte[] ciphertext() {
        return ciphertext;
    }

    public byte[] tag() {
        return tag;
    }

    public byte[] mac() {
        return mac;
    }

    public String version() {
        return version;
    }

    public Map<String, String> toDict() {
        Map<String, String> d = new LinkedHashMap<>();
        d.put(ENVELOPE_VERSION, version);
        d.put(ENVELOPE_SESSION_ID, sessionId);
        d.put(ENVELOPE_IV, Base64.getEncoder().encodeToString(iv));
        d.put(ENVELOPE_CIPHERTEXT, Base64.getEncoder().encodeToString(ciphertext));
        d.put(ENVELOPE_TAG, Base64.getEncoder().encodeToString(tag));
        d.put(ENVELOPE_MAC, Base64.getEncoder().encodeToString(mac));
        return d;
    }

    public static StlsEnvelope fromDict(Map<String, String> data) {
        String version = data.getOrDefault(ENVELOPE_VERSION, STLS_VERSION);
        return new StlsEnvelope(
                data.get(ENVELOPE_SESSION_ID),
                Base64.getDecoder().decode(data.get(ENVELOPE_IV)),
                Base64.getDecoder().decode(data.get(ENVELOPE_CIPHERTEXT)),
                Base64.getDecoder().decode(data.get(ENVELOPE_TAG)),
                Base64.getDecoder().decode(data.get(ENVELOPE_MAC)),
                version);
    }
}

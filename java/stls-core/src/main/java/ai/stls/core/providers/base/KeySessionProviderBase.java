package ai.stls.core.providers.base;

import ai.stls.core.providers.KeySessionProvider;
import ai.stls.core.providers.KeySessionProviderType;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.CompletableFuture;

/**
 * KeySessionProvider with a hard-coded fixed key. Used for development,
 * testing and CI. The key is known to both sides with no negotiation.
 *
 * Port of KeySessionProviderBase in python/stls-core and node/stls-core
 * (providers/base.ts).
 */
public final class KeySessionProviderBase implements KeySessionProvider {

    private static final String BASE_KEY_ID = "base-session-key-identifier";
    private static final byte[] BASE_KEY_DATA = "0123456789abcdef".getBytes(StandardCharsets.UTF_8); // 16 bytes, enough for HKDF-Expand

    private final KeySessionProviderType sessionType;
    private String kid = BASE_KEY_ID;

    public KeySessionProviderBase(KeySessionProviderType sessionType) {
        this.sessionType = sessionType;
    }

    @Override
    public KeySessionProviderType getSessionType() {
        return sessionType;
    }

    @Override
    public CompletableFuture<String> getSessionKeyIdentifier(String hintKid) {
        return CompletableFuture.completedFuture(kid);
    }

    @Override
    public void setSessionKeyIdentifier(String sessionKeyIdentifier) {
        this.kid = sessionKeyIdentifier;
    }

    @Override
    public CompletableFuture<byte[]> getSessionKeyData(String sessionKeyIdentifier) {
        return CompletableFuture.completedFuture(BASE_KEY_DATA);
    }

    @Override
    public String getPeerIdentity() {
        return "base-peer";
    }
}

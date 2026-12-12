package ai.stls.core.handshake;

import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import static ai.stls.core.StlsCoreConstants.ENV_HANDSHAKE_SIGNING_KEY_ED25519;
import static ai.stls.core.StlsCoreConstants.ENV_HANDSHAKE_SIGNING_KEY_MLDSA;

/**
 * Signs with whichever of Ed25519/ML-DSA-65 private keys are configured
 * — both, if both are, for the hybrid guarantee. Port of node/stls-core's
 * {@code StaticPinnedKeySigner} (handshake-identity.ts) / python/stls-core's
 * equivalent.
 */
public final class StaticPinnedKeySigner implements HandshakeIdentitySigner {

    private final byte[] ed25519PrivateKey;
    private final byte[] mldsaSecretKey;

    public StaticPinnedKeySigner(byte[] ed25519PrivateKey, byte[] mldsaSecretKey) {
        if (ed25519PrivateKey == null && mldsaSecretKey == null) {
            throw new IllegalArgumentException(
                    "StaticPinnedKeySigner needs at least one of ed25519PrivateKey or mldsaSecretKey");
        }
        this.ed25519PrivateKey = ed25519PrivateKey;
        this.mldsaSecretKey = mldsaSecretKey;
    }

    @Override
    public Map<String, String> sign(byte[] transcript) {
        Map<String, String> signatures = new HashMap<>();
        if (ed25519PrivateKey != null) {
            signatures.put("ed25519", Base64.getEncoder().encodeToString(
                    HandshakeIdentity.ed25519Sign(ed25519PrivateKey, transcript)));
        }
        if (mldsaSecretKey != null) {
            signatures.put("mldsa65", Base64.getEncoder().encodeToString(
                    HandshakeIdentity.mldsaSign(mldsaSecretKey, transcript)));
        }
        return signatures;
    }

    /** Empty if neither signing-key env var is set. */
    public static Optional<StaticPinnedKeySigner> fromEnv() {
        String edRaw = System.getenv(ENV_HANDSHAKE_SIGNING_KEY_ED25519);
        String mlRaw = System.getenv(ENV_HANDSHAKE_SIGNING_KEY_MLDSA);
        if ((edRaw == null || edRaw.isBlank()) && (mlRaw == null || mlRaw.isBlank())) {
            return Optional.empty();
        }
        byte[] ed25519PrivateKey = (edRaw == null || edRaw.isBlank()) ? null : Base64.getDecoder().decode(edRaw);
        byte[] mldsaSecretKey = (mlRaw == null || mlRaw.isBlank()) ? null : Base64.getDecoder().decode(mlRaw);
        return Optional.of(new StaticPinnedKeySigner(ed25519PrivateKey, mldsaSecretKey));
    }
}

package ai.stls.core.handshake;

import java.util.Base64;
import java.util.Map;
import java.util.Optional;

import static ai.stls.core.StlsCoreConstants.ENV_HANDSHAKE_TRUSTED_KEY_ED25519;
import static ai.stls.core.StlsCoreConstants.ENV_HANDSHAKE_TRUSTED_KEY_MLDSA;

/**
 * Verifies against statically pinned public keys — same spirit as SSH
 * host-key pinning, per issue #99's own remediation note. Port of
 * node/stls-core's {@code StaticPinnedKeyVerifier} (handshake-identity.ts)
 * / python/stls-core's equivalent.
 *
 * If BOTH keys are configured, BOTH signatures must verify: this is
 * deliberately stricter than "at least one passes", which would let an
 * attacker who had broken just ONE of the two algorithms forge a
 * valid-looking handshake — defeating the hybrid guarantee.
 */
public final class StaticPinnedKeyVerifier implements HandshakeIdentityVerifier {

    private final byte[] ed25519PublicKey;
    private final byte[] mldsaPublicKey;

    public StaticPinnedKeyVerifier(byte[] ed25519PublicKey, byte[] mldsaPublicKey) {
        if (ed25519PublicKey == null && mldsaPublicKey == null) {
            throw new IllegalArgumentException(
                    "StaticPinnedKeyVerifier needs at least one of ed25519PublicKey or mldsaPublicKey");
        }
        this.ed25519PublicKey = ed25519PublicKey;
        this.mldsaPublicKey = mldsaPublicKey;
    }

    @Override
    public boolean verify(byte[] transcript, Map<String, String> signatures) {
        if (ed25519PublicKey != null) {
            String sigB64 = signatures.get("ed25519");
            if (sigB64 == null || !safeVerify(HandshakeIdentity::ed25519Verify, ed25519PublicKey, transcript, sigB64)) {
                return false;
            }
        }
        if (mldsaPublicKey != null) {
            String sigB64 = signatures.get("mldsa65");
            if (sigB64 == null || !safeVerify(HandshakeIdentity::mldsaVerify, mldsaPublicKey, transcript, sigB64)) {
                return false;
            }
        }
        return true;
    }

    private interface VerifyFn {
        boolean verify(byte[] publicKey, byte[] message, byte[] signature);
    }

    private static boolean safeVerify(VerifyFn verifyFn, byte[] publicKey, byte[] transcript, String sigB64) {
        byte[] signature;
        try {
            signature = Base64.getDecoder().decode(sigB64);
        } catch (IllegalArgumentException e) {
            return false;
        }
        return verifyFn.verify(publicKey, transcript, signature);
    }

    /** Empty if neither trusted-key env var is set. */
    public static Optional<StaticPinnedKeyVerifier> fromEnv() {
        String edRaw = System.getenv(ENV_HANDSHAKE_TRUSTED_KEY_ED25519);
        String mlRaw = System.getenv(ENV_HANDSHAKE_TRUSTED_KEY_MLDSA);
        if ((edRaw == null || edRaw.isBlank()) && (mlRaw == null || mlRaw.isBlank())) {
            return Optional.empty();
        }
        byte[] ed25519PublicKey = (edRaw == null || edRaw.isBlank()) ? null : Base64.getDecoder().decode(edRaw);
        byte[] mldsaPublicKey = (mlRaw == null || mlRaw.isBlank()) ? null : Base64.getDecoder().decode(mlRaw);
        return Optional.of(new StaticPinnedKeyVerifier(ed25519PublicKey, mldsaPublicKey));
    }
}

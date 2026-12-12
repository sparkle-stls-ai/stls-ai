package ai.stls.core.handshake;

import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator;
import org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator;
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.crypto.signers.MLDSASigner;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

/**
 * Long-term handshake identity (issue #99): a server authentication
 * factor bound into the PQC handshake transcript, closing the
 * active-MITM gap the ephemeral-session-derived HMAC proof
 * ({@link ai.stls.core.crypto.HandshakeProof}) cannot close — that
 * proof is keyed from the very sessionKey a MITM running two
 * independent handshakes (one per side) would itself derive honestly,
 * so it proves nothing about which party the client is really talking
 * to.
 *
 * Pluggable, same shape as {@link ai.stls.core.providers.KeySessionProvider}:
 * stls-core defines the interface ({@link HandshakeIdentitySigner}/
 * {@link HandshakeIdentityVerifier}) and a minimal default implementation
 * ({@link StaticPinnedKeySigner}/{@link StaticPinnedKeyVerifier} — static
 * pinned keys, same spirit as SSH host-key pinning), not a full
 * trust-registry lookup.
 *
 * Signature scheme: hybrid Ed25519 + ML-DSA-65, mirroring the
 * handshake's own hybrid X25519 + ML-KEM-768 KEM (same rationale:
 * breaking one algorithm alone must not be enough). Both via
 * BouncyCastle's lightweight crypto API ({@code org.bouncycastle.crypto.*}),
 * matching the style already used for the KEM side
 * ({@link ai.stls.core.providers.pqc.PqcCrypto}) rather than the JCE
 * {@code Provider}/{@code java.security.Signature} API — cross-language
 * interoperable with the Python (cryptography/liboqs-python) and Node
 * (@noble/curves/@noble/post-quantum) implementations: signatures
 * produced by any one of the three verify correctly against the other
 * two.
 *
 * Rollout posture: both signing (server) and verification (client) are
 * no-ops unless their respective env vars are set — upgrading the code
 * alone changes nothing. {@code STLS_HANDSHAKE_IDENTITY_REQUIRED}
 * governs whether a handshake WITHOUT a valid signature is still
 * accepted (default, "false", for a safe rolling upgrade) or rejected
 * outright ("true" — flip this only once every peer in the deployment
 * has been upgraded).
 *
 * Port of python/stls-core/src/stls_core/stls_core_handshake_identity.py
 * and node/stls-core/src/handshake-identity.ts.
 */
public final class HandshakeIdentity {

    private static final SecureRandom RANDOM = new SecureRandom();

    private HandshakeIdentity() {
    }

    // -------------------------------------------------------------------
    // Ed25519 primitives
    // -------------------------------------------------------------------

    public record Ed25519KeyPair(byte[] privateKey, byte[] publicKey) {
    }

    public static Ed25519KeyPair ed25519GenerateKeypair() {
        Ed25519KeyPairGenerator generator = new Ed25519KeyPairGenerator();
        generator.init(new Ed25519KeyGenerationParameters(RANDOM));
        var keyPair = generator.generateKeyPair();
        Ed25519PrivateKeyParameters privateKey = (Ed25519PrivateKeyParameters) keyPair.getPrivate();
        Ed25519PublicKeyParameters publicKey = (Ed25519PublicKeyParameters) keyPair.getPublic();
        return new Ed25519KeyPair(privateKey.getEncoded(), publicKey.getEncoded());
    }

    public static byte[] ed25519Sign(byte[] privateKey, byte[] message) {
        Ed25519Signer signer = new Ed25519Signer();
        signer.init(true, new Ed25519PrivateKeyParameters(privateKey, 0));
        signer.update(message, 0, message.length);
        return signer.generateSignature();
    }

    /** Never throws — returns false on any malformed input or mismatch. */
    public static boolean ed25519Verify(byte[] publicKey, byte[] message, byte[] signature) {
        try {
            Ed25519Signer verifier = new Ed25519Signer();
            verifier.init(false, new Ed25519PublicKeyParameters(publicKey, 0));
            verifier.update(message, 0, message.length);
            return verifier.verifySignature(signature);
        } catch (RuntimeException e) {
            return false;
        }
    }

    // -------------------------------------------------------------------
    // ML-DSA-65 primitives
    // -------------------------------------------------------------------

    /** Same (publicKey, secretKey) order convention as PqcCrypto.MlkemKeyPair. */
    public record MldsaKeyPair(byte[] publicKey, byte[] secretKey) {
    }

    public static MldsaKeyPair mldsaGenerateKeypair() {
        MLDSAKeyPairGenerator generator = new MLDSAKeyPairGenerator();
        generator.init(new MLDSAKeyGenerationParameters(RANDOM, MLDSAParameters.ml_dsa_65));
        var keyPair = generator.generateKeyPair();
        MLDSAPrivateKeyParameters privateKey = (MLDSAPrivateKeyParameters) keyPair.getPrivate();
        MLDSAPublicKeyParameters publicKey = (MLDSAPublicKeyParameters) keyPair.getPublic();
        return new MldsaKeyPair(publicKey.getEncoded(), privateKey.getEncoded());
    }

    public static byte[] mldsaSign(byte[] secretKey, byte[] message) {
        MLDSASigner signer = new MLDSASigner();
        signer.init(true, new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, secretKey));
        signer.update(message, 0, message.length);
        try {
            return signer.generateSignature();
        } catch (Exception e) {
            throw new RuntimeException("ML-DSA-65 signing failed: " + e.getMessage(), e);
        }
    }

    /** Never throws — returns false on any malformed input or mismatch. */
    public static boolean mldsaVerify(byte[] publicKey, byte[] message, byte[] signature) {
        try {
            MLDSASigner verifier = new MLDSASigner();
            verifier.init(false, new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, publicKey));
            verifier.update(message, 0, message.length);
            return verifier.verifySignature(signature);
        } catch (RuntimeException e) {
            return false;
        }
    }

    // -------------------------------------------------------------------
    // Transcript builder
    // -------------------------------------------------------------------

    private static byte[] lengthPrefixed(byte[][] parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts) {
            out.write((part.length >>> 8) & 0xFF);
            out.write(part.length & 0xFF);
            out.write(part, 0, part.length);
        }
        return out.toByteArray();
    }

    /**
     * Self-delimiting (length-prefixed) transcript the long-term
     * identity signature covers.
     *
     * Unlike {@link ai.stls.core.crypto.HandshakeProof}'s HMAC
     * transcript — which can safely omit serverX25519PublicKey/
     * mlkemCiphertext, since tampering with either already desyncs the
     * sessionKey the proof itself is keyed with — THIS transcript MUST
     * include both.
     *
     * Why: the threat model for #99 is a full two-sided MITM, not
     * passive tampering. An attacker impersonating the server to the
     * client can run its OWN perfectly valid KEM exchange directly with
     * the client — no cryptographic forgery needed there at all — the
     * only thing it lacks is the server's long-term private signing
     * key. If the signature didn't cover the KEM output fields, the
     * attacker could take a response the real server genuinely signed
     * for an unrelated, legitimate exchange, strip out the real
     * serverX25519PublicKey/mlkemCiphertext, splice in its OWN
     * freshly-generated ones, and relay that — still carrying a
     * technically-valid signature, since those fields were never
     * covered — defeating the whole point of #99. Covering the KEM
     * output closes that splice.
     */
    public static byte[] buildHandshakeIdentityTranscript(
            String sessionId, String kid, String protocol, String encryption, String hmacAlgorithm,
            String keyDerivation, byte[] nonce, byte[] serverX25519PublicKey, byte[] mlkemCiphertext) {
        return lengthPrefixed(new byte[][]{
                sessionId.getBytes(StandardCharsets.UTF_8),
                kid.getBytes(StandardCharsets.UTF_8),
                protocol.getBytes(StandardCharsets.UTF_8),
                encryption.getBytes(StandardCharsets.UTF_8),
                hmacAlgorithm.getBytes(StandardCharsets.UTF_8),
                keyDerivation.getBytes(StandardCharsets.UTF_8),
                nonce,
                serverX25519PublicKey,
                mlkemCiphertext,
        });
    }

    /** True if STLS_HANDSHAKE_IDENTITY_REQUIRED=true — see its own Javadoc note in StlsCoreConstants for the rollout posture this governs. */
    public static boolean handshakeIdentityRequired() {
        String value = System.getenv(ai.stls.core.StlsCoreConstants.ENV_HANDSHAKE_IDENTITY_REQUIRED);
        return value != null && value.trim().equalsIgnoreCase("true");
    }
}

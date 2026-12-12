/**
 * handshake-identity.ts
 * ----------------------
 * Long-term handshake identity (issue #99): a server authentication
 * factor bound into the PQC handshake transcript, closing the active-MITM
 * gap the ephemeral-session-derived HMAC proof (computeHandshakeProof())
 * cannot close — that proof is keyed from the very sessionKey a MITM
 * running two independent handshakes (one per side) would itself derive
 * honestly, so it proves nothing about which party the client is really
 * talking to.
 *
 * Pluggable, same shape as KeySessionProvider: stls-core defines the
 * interface and a minimal default implementation (static pinned keys,
 * same spirit as SSH host-key pinning), not a full trust-registry lookup
 * — that needs stls-identity's DID/VC infrastructure, which depends on
 * stls-core and therefore cannot be depended on back from here without a
 * cycle. A richer HandshakeIdentityVerifier backed by a trust registry
 * can be written in stls-identity and injected here later, with no wire
 * format change.
 *
 * Signature scheme: hybrid Ed25519 + ML-DSA-65, mirroring the handshake's
 * own hybrid X25519 + ML-KEM-768 KEM (same rationale: breaking one
 * algorithm alone must not be enough). Both via @noble/curves and
 * @noble/post-quantum — the same libraries providers/pqc.ts already uses
 * for the KEM side; verified cross-language interoperable with the
 * Python side's cryptography/liboqs-python implementation (signatures
 * produced by one verify correctly against the other, both directions).
 *
 * Rollout posture: both signing (server) and verification (client) are
 * no-ops unless their respective env vars are set — upgrading the code
 * alone changes nothing. STLS_HANDSHAKE_IDENTITY_REQUIRED governs whether
 * a handshake WITHOUT a valid signature is still accepted (default,
 * "false", for a safe rolling upgrade) or rejected outright ("true" —
 * flip this only once every peer in the deployment has been upgraded).
 *
 * Port of python/stls-core/src/stls_core/stls_core_handshake_identity.py.
 */

import { ed25519 } from "@noble/curves/ed25519.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

import {
  ENV_HANDSHAKE_IDENTITY_REQUIRED,
  ENV_HANDSHAKE_SIGNING_KEY_ED25519,
  ENV_HANDSHAKE_SIGNING_KEY_MLDSA,
  ENV_HANDSHAKE_TRUSTED_KEY_ED25519,
  ENV_HANDSHAKE_TRUSTED_KEY_MLDSA,
} from "./constants.js";

// ---------------------------------------------------------------------------
// Ed25519 primitives
// ---------------------------------------------------------------------------

export function ed25519GenerateKeypair(): { privateKey: Buffer; publicKey: Buffer } {
  const { secretKey, publicKey } = ed25519.keygen();
  return { privateKey: Buffer.from(secretKey), publicKey: Buffer.from(publicKey) };
}

export function ed25519Sign(privateKey: Buffer, message: Buffer): Buffer {
  return Buffer.from(ed25519.sign(message, privateKey));
}

/** Never throws — returns false on any malformed input or mismatch. */
export function ed25519Verify(publicKey: Buffer, message: Buffer, signature: Buffer): boolean {
  try {
    return ed25519.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// ML-DSA-65 primitives
// ---------------------------------------------------------------------------

/** Returns (publicKey, secretKey) — same (pub, sk) order convention as mlkemGenerateKeypair(). */
export function mldsaGenerateKeypair(): { publicKey: Buffer; secretKey: Buffer } {
  const { secretKey, publicKey } = ml_dsa65.keygen();
  return { publicKey: Buffer.from(publicKey), secretKey: Buffer.from(secretKey) };
}

export function mldsaSign(secretKey: Buffer, message: Buffer): Buffer {
  return Buffer.from(ml_dsa65.sign(message, secretKey));
}

/** Never throws — returns false on any malformed input or mismatch. */
export function mldsaVerify(publicKey: Buffer, message: Buffer, signature: Buffer): boolean {
  try {
    return ml_dsa65.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Transcript builder
// ---------------------------------------------------------------------------

function lengthPrefixed(parts: Buffer[]): Buffer {
  const chunks: Buffer[] = [];
  for (const part of parts) {
    const header = Buffer.alloc(2);
    header.writeUInt16BE(part.length, 0);
    chunks.push(header, part);
  }
  return Buffer.concat(chunks);
}

/**
 * Self-delimiting (length-prefixed) transcript the long-term identity
 * signature covers.
 *
 * Unlike computeHandshakeProof()'s HMAC transcript — which can safely
 * omit serverX25519PublicKey/mlkemCiphertext, since tampering with
 * either already desyncs the sessionKey the proof itself is keyed with
 * — THIS transcript MUST include both.
 *
 * Why: the threat model for #99 is a full two-sided MITM, not passive
 * tampering. An attacker impersonating the server to the client can run
 * its OWN perfectly valid KEM exchange directly with the client — no
 * cryptographic forgery needed there at all — the only thing it lacks
 * is the server's long-term private signing key. If the signature
 * didn't cover the KEM output fields, the attacker could take a
 * response the real server genuinely signed for an unrelated,
 * legitimate exchange, strip out the real serverX25519PublicKey/
 * mlkemCiphertext, splice in its OWN freshly-generated ones, and relay
 * that — still carrying a technically-valid signature, since those
 * fields were never covered — defeating the whole point of #99.
 * Covering the KEM output closes that splice.
 */
export function buildHandshakeIdentityTranscript(params: {
  sessionId: string;
  kid: string;
  protocol: string;
  encryption: string;
  hmacAlgorithm: string;
  keyDerivation: string;
  nonce: Buffer;
  serverX25519PublicKey: Buffer;
  mlkemCiphertext: Buffer;
}): Buffer {
  const textFields = [
    params.sessionId,
    params.kid,
    params.protocol,
    params.encryption,
    params.hmacAlgorithm,
    params.keyDerivation,
  ].map((s) => Buffer.from(s, "utf-8"));
  const rawFields = [params.nonce, params.serverX25519PublicKey, params.mlkemCiphertext];
  return lengthPrefixed([...textFields, ...rawFields]);
}

// ---------------------------------------------------------------------------
// Pluggable signer / verifier interface
// ---------------------------------------------------------------------------

/** Server-side: signs a handshake transcript with a long-term identity key. */
export interface HandshakeIdentitySigner {
  /**
   * Returns base64-encoded signatures keyed by algorithm name, e.g.
   * { ed25519: "...", mldsa65: "..." }. Only algorithms this signer
   * actually holds a key for appear in the result.
   */
  sign(transcript: Buffer): Record<string, string>;
}

/** Client-side: verifies a handshake transcript's signature(s) against a long-term identity key. */
export interface HandshakeIdentityVerifier {
  /**
   * True only if every algorithm this verifier is configured for has a
   * matching, valid entry in `signatures` — a missing or invalid entry
   * for ANY configured algorithm is a failure, not a partial pass. See
   * StaticPinnedKeyVerifier for why.
   */
  verify(transcript: Buffer, signatures: Record<string, string>): boolean;
}

/**
 * Signs with whichever of Ed25519/ML-DSA-65 private keys are configured
 * — both, if both are, for the hybrid guarantee.
 */
export class StaticPinnedKeySigner implements HandshakeIdentitySigner {
  private readonly ed25519PrivateKey?: Buffer;
  private readonly mldsaSecretKey?: Buffer;

  constructor(options: { ed25519PrivateKey?: Buffer; mldsaSecretKey?: Buffer }) {
    if (options.ed25519PrivateKey === undefined && options.mldsaSecretKey === undefined) {
      throw new Error("StaticPinnedKeySigner needs at least one of ed25519PrivateKey or mldsaSecretKey");
    }
    this.ed25519PrivateKey = options.ed25519PrivateKey;
    this.mldsaSecretKey = options.mldsaSecretKey;
  }

  sign(transcript: Buffer): Record<string, string> {
    const signatures: Record<string, string> = {};
    if (this.ed25519PrivateKey !== undefined) {
      signatures.ed25519 = ed25519Sign(this.ed25519PrivateKey, transcript).toString("base64");
    }
    if (this.mldsaSecretKey !== undefined) {
      signatures.mldsa65 = mldsaSign(this.mldsaSecretKey, transcript).toString("base64");
    }
    return signatures;
  }

  /** Returns undefined (no signing) if neither signing-key env var is set. */
  static fromEnv(): StaticPinnedKeySigner | undefined {
    const edRaw = process.env[ENV_HANDSHAKE_SIGNING_KEY_ED25519];
    const mlRaw = process.env[ENV_HANDSHAKE_SIGNING_KEY_MLDSA];
    if (!edRaw && !mlRaw) {
      return undefined;
    }
    return new StaticPinnedKeySigner({
      ed25519PrivateKey: edRaw ? Buffer.from(edRaw, "base64") : undefined,
      mldsaSecretKey: mlRaw ? Buffer.from(mlRaw, "base64") : undefined,
    });
  }
}

/**
 * Verifies against statically pinned public keys — same spirit as SSH
 * host-key pinning, per issue #99's own remediation note.
 *
 * If BOTH keys are configured, BOTH signatures must verify: this is
 * deliberately stricter than "at least one passes", which would let an
 * attacker who had broken just ONE of the two algorithms forge a
 * valid-looking handshake — defeating the hybrid guarantee.
 */
export class StaticPinnedKeyVerifier implements HandshakeIdentityVerifier {
  private readonly ed25519PublicKey?: Buffer;
  private readonly mldsaPublicKey?: Buffer;

  constructor(options: { ed25519PublicKey?: Buffer; mldsaPublicKey?: Buffer }) {
    if (options.ed25519PublicKey === undefined && options.mldsaPublicKey === undefined) {
      throw new Error("StaticPinnedKeyVerifier needs at least one of ed25519PublicKey or mldsaPublicKey");
    }
    this.ed25519PublicKey = options.ed25519PublicKey;
    this.mldsaPublicKey = options.mldsaPublicKey;
  }

  verify(transcript: Buffer, signatures: Record<string, string>): boolean {
    if (this.ed25519PublicKey !== undefined) {
      const sigB64 = signatures.ed25519;
      if (!sigB64 || !this.safeVerify(ed25519Verify, this.ed25519PublicKey, transcript, sigB64)) {
        return false;
      }
    }
    if (this.mldsaPublicKey !== undefined) {
      const sigB64 = signatures.mldsa65;
      if (!sigB64 || !this.safeVerify(mldsaVerify, this.mldsaPublicKey, transcript, sigB64)) {
        return false;
      }
    }
    return true;
  }

  private safeVerify(
    verifyFn: (publicKey: Buffer, message: Buffer, signature: Buffer) => boolean,
    publicKey: Buffer,
    transcript: Buffer,
    sigB64: string,
  ): boolean {
    let signature: Buffer;
    try {
      signature = Buffer.from(sigB64, "base64");
    } catch {
      return false;
    }
    return verifyFn(publicKey, transcript, signature);
  }

  /** Returns undefined (no verification) if neither trusted-key env var is set. */
  static fromEnv(): StaticPinnedKeyVerifier | undefined {
    const edRaw = process.env[ENV_HANDSHAKE_TRUSTED_KEY_ED25519];
    const mlRaw = process.env[ENV_HANDSHAKE_TRUSTED_KEY_MLDSA];
    if (!edRaw && !mlRaw) {
      return undefined;
    }
    return new StaticPinnedKeyVerifier({
      ed25519PublicKey: edRaw ? Buffer.from(edRaw, "base64") : undefined,
      mldsaPublicKey: mlRaw ? Buffer.from(mlRaw, "base64") : undefined,
    });
  }
}

/** True if STLS_HANDSHAKE_IDENTITY_REQUIRED=true — see its docstring in constants.ts for the rollout posture this governs. */
export function handshakeIdentityRequired(): boolean {
  return (process.env[ENV_HANDSHAKE_IDENTITY_REQUIRED] ?? "false").trim().toLowerCase() === "true";
}

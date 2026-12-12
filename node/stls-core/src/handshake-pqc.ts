/**
 * handshake-pqc.ts
 * ----------------
 * Port of python/stls-core/src/stls_core/stls_core_handshake_pqc.py.
 *
 * STLS handshake with hybrid X25519 + ML-KEM-768 key agreement. A
 * dedicated endpoint (distinct from the standard handshake in
 * handshake.ts), active when KEY_PROVIDER_NAME=pqc. See the diagram in
 * the Python module for the full client/server flow.
 *
 * Issues #99/#106 — what the HMAC proof above DOESN'T cover:
 * computeHandshakeProof() is keyed from the sessionKey itself, which an
 * active two-sided MITM derives honestly on BOTH legs it runs (one
 * toward the real client, one toward the real server) — it proves
 * mutual possession of a key, not WHICH party the client is really
 * talking to. performPqcHandshake() additionally negotiates a protocol
 * version (request.supportedProtocols, issue #106) and, if
 * identitySigner is configured (issue #99 — see handshake-identity.ts),
 * signs the response's transcript with a long-term identity key. The
 * client verifies that signature via verifyPqcHandshakeIdentity() in
 * performPqcClientHandshake() (client-handshake.ts) — THAT is what
 * actually closes the MITM gap; the HMAC proof still only protects
 * against passive tampering, exactly as before.
 */

import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { STLS_VERSION, STLS_VERSION_2_0, SUPPORTED_PROTOCOL_VERSIONS } from "./constants.js";
import { computeHandshakeProof, type StlsDirection } from "./crypto.js";
import type { SessionCache } from "./session.js";
import {
  buildHandshakeIdentityTranscript,
  handshakeIdentityRequired,
  StaticPinnedKeySigner,
  type HandshakeIdentitySigner,
  type HandshakeIdentityVerifier,
} from "./handshake-identity.js";
import {
  deriveHybridKey,
  mlkemDecap,
  mlkemEncap,
  x25519Exchange,
  x25519GenerateKeypair,
} from "./providers/pqc.js";

// ---------------------------------------------------------------------------
// Wire format
// ---------------------------------------------------------------------------

export interface PQCHandshakeRequest {
  client_id: string;
  /** 32 random bytes, base64 — HMAC proof + HKDF salt. Single-use. */
  nonce: string;
  /** Client's X25519 public key, 32 bytes base64. */
  x25519_public_key: string;
  /** Client's ML-KEM-768 public key, base64. */
  mlkem_public_key: string;
  /** Legacy single-version field, kept for older clients. Ignored by a server new enough to read supported_protocols. */
  protocol: string;
  /**
   * All protocol versions this client can speak (issue #106); the
   * server negotiates the highest one both sides support. undefined
   * (field absent) means an old client that predates #106 — treated as
   * supporting ONLY `protocol` above, never defaulted to this build's
   * full capability list.
   */
  supported_protocols?: string[];
}

export function generatePqcHandshakeRequest(
  clientId: string,
  x25519PublicKeyBytes: Buffer,
  mlkemPublicKeyBytes: Buffer,
): PQCHandshakeRequest {
  return {
    client_id: clientId,
    nonce: randomBytes(32).toString("base64"),
    x25519_public_key: x25519PublicKeyBytes.toString("base64"),
    mlkem_public_key: mlkemPublicKeyBytes.toString("base64"),
    protocol: STLS_VERSION,
    supported_protocols: [...SUPPORTED_PROTOCOL_VERSIONS],
  };
}

export interface PQCHandshakeResponse {
  session_id: string;
  kid: string;
  /**
   * HMAC-SHA256(proof_key, session_id‖kid‖protocol‖encryption‖hmac‖
   * key_derivation‖nonce), base64, proof_key itself HKDF-derived from
   * session_key (see computeHandshakeProof(), issue #36).
   */
  proof: string;
  /** Server's X25519 public key, 32 bytes base64. */
  server_x25519_public_key: string;
  /** ML-KEM-768 ciphertext, base64. */
  mlkem_ciphertext: string;
  /** Negotiated STLS protocol version (issue #106) — the highest version both client and server declared support for, NOT simply echoed back. */
  protocol: string;
  encryption: string;
  hmac: string;
  key_derivation: string;
  /**
   * Long-term identity signature(s) over this response's transcript
   * (issue #99), base64 per algorithm (e.g. { ed25519: "...", mldsa65:
   * "..." }). Empty if the server has no signing key configured — see
   * handshakeIdentityRequired() for whether that's acceptable to the
   * client.
   */
  identity_signatures: Record<string, string>;
}

export class PQCHandshakeError extends Error {
  constructor(
    message: string,
    public readonly code: number = -32603,
  ) {
    super(message);
    this.name = "PQCHandshakeError";
  }
}

// ---------------------------------------------------------------------------
// Server-side: performPqcHandshake()
// ---------------------------------------------------------------------------

export interface PerformPqcHandshakeOptions {
  /** See PerformPqcClientHandshakeOptions.direction. */
  direction?: StlsDirection;
  /**
   * Issue #99: signs the response's transcript with a long-term
   * identity key. undefined (default) reads
   * StaticPinnedKeySigner.fromEnv() — if neither signing-key env var is
   * set, that resolves to undefined too, and no signature is added
   * unless STLS_HANDSHAKE_IDENTITY_REQUIRED=true, in which case the
   * handshake is refused instead of proceeding unauthenticated.
   * Resolved HERE rather than by every caller (stls-mcp's PQC handshake
   * route handler), so it never has to change to pick up the new env
   * vars.
   */
  identitySigner?: HandshakeIdentitySigner;
}

/**
 * Unlike performHandshake(), this does not require a KeySessionProvider:
 * the session_key is derived locally via the KEM, with no external service.
 */
export async function performPqcHandshake(
  request: PQCHandshakeRequest,
  sessionCache: SessionCache,
  options: PerformPqcHandshakeOptions = {},
): Promise<PQCHandshakeResponse> {
  const direction = options.direction;
  const identitySigner = options.identitySigner ?? StaticPinnedKeySigner.fromEnv();

  let nonce: Buffer;
  try {
    nonce = Buffer.from(request.nonce, "base64");
    if (nonce.length < 16) {
      throw new PQCHandshakeError(`Nonce too short: ${nonce.length} bytes (minimum 16)`, -32600);
    }
  } catch (exc) {
    if (exc instanceof PQCHandshakeError) throw exc;
    throw new PQCHandshakeError(`Nonce is not valid base64: ${(exc as Error).message}`, -32600);
  }

  let clientX25519Pub: Buffer;
  try {
    clientX25519Pub = Buffer.from(request.x25519_public_key, "base64");
    if (clientX25519Pub.length !== 32) {
      throw new PQCHandshakeError(
        `x25519_public_key must be 32 bytes, got ${clientX25519Pub.length}`,
        -32600,
      );
    }
  } catch (exc) {
    if (exc instanceof PQCHandshakeError) throw exc;
    throw new PQCHandshakeError(
      `x25519_public_key is not valid base64: ${(exc as Error).message}`,
      -32600,
    );
  }

  let clientMlkemPub: Buffer;
  try {
    clientMlkemPub = Buffer.from(request.mlkem_public_key, "base64");
  } catch (exc) {
    throw new PQCHandshakeError(
      `mlkem_public_key is not valid base64: ${(exc as Error).message}`,
      -32600,
    );
  }

  // ── Negotiate the protocol version (issue #106) ─────────────────────────
  // supported_protocols absent (undefined) means an old, pre-#106 client
  // — treat it as supporting ONLY its legacy `protocol` value, never
  // silently upgraded to this build's full capability list.
  const clientVersions = request.supported_protocols ?? [request.protocol];
  let negotiatedProtocol: string | undefined;
  for (let i = SUPPORTED_PROTOCOL_VERSIONS.length - 1; i >= 0; i--) {
    // highest first
    const candidate = SUPPORTED_PROTOCOL_VERSIONS[i];
    if (clientVersions.includes(candidate)) {
      negotiatedProtocol = candidate;
      break;
    }
  }
  if (negotiatedProtocol === undefined) {
    throw new PQCHandshakeError(
      `No protocol version in common: client supports ${JSON.stringify(clientVersions)}, ` +
        `server supports ${JSON.stringify(SUPPORTED_PROTOCOL_VERSIONS)}`,
      -32600,
    );
  }
  if (handshakeIdentityRequired() && negotiatedProtocol !== STLS_VERSION_2_0) {
    throw new PQCHandshakeError(
      `STLS_HANDSHAKE_IDENTITY_REQUIRED is set but negotiated protocol is ` +
        `'${negotiatedProtocol}' (client supports ${JSON.stringify(clientVersions)}) — ` +
        `refusing to fall back to the unauthenticated '${STLS_VERSION}' scheme`,
      -32600,
    );
  }
  if (handshakeIdentityRequired() && identitySigner === undefined) {
    throw new PQCHandshakeError(
      "STLS_HANDSHAKE_IDENTITY_REQUIRED is set but no identitySigner is configured on this server",
    );
  }

  const sessionId = randomUUID();
  const kid = randomUUID(); // PQC kid = fresh UUID, distinct per session

  let serverX25519Priv: Buffer, serverX25519Pub: Buffer;
  try {
    ({ secretKey: serverX25519Priv, publicKey: serverX25519Pub } = x25519GenerateKeypair());
  } catch (exc) {
    throw new PQCHandshakeError(`Error generating the X25519 keypair: ${(exc as Error).message}`);
  }

  let x25519Secret: Buffer;
  try {
    x25519Secret = x25519Exchange(serverX25519Priv, clientX25519Pub);
  } catch (exc) {
    throw new PQCHandshakeError(`X25519 DH exchange failed: ${(exc as Error).message}`);
  }

  let mlkemCiphertext: Buffer, mlkemSecret: Buffer;
  try {
    ({ ciphertext: mlkemCiphertext, sharedSecret: mlkemSecret } = mlkemEncap(clientMlkemPub));
  } catch (exc) {
    throw new PQCHandshakeError(`ML-KEM encapsulation failed: ${(exc as Error).message}`);
  }

  let sessionKey: Buffer;
  try {
    sessionKey = deriveHybridKey(x25519Secret, mlkemSecret, nonce);
  } catch (exc) {
    throw new PQCHandshakeError(`HKDF derivation failed: ${(exc as Error).message}`);
  }

  // Built without `proof` first so computeHandshakeProof() binds exactly
  // what this response declares — not just the nonce (#36).
  // server_x25519_public_key/mlkem_ciphertext don't need to be in the
  // proof input: tampering with either already makes the client derive
  // a different session_key via its own KEM computation, which the
  // proof check catches regardless.
  const response: PQCHandshakeResponse = {
    session_id: sessionId,
    kid,
    proof: "",
    server_x25519_public_key: serverX25519Pub.toString("base64"),
    mlkem_ciphertext: mlkemCiphertext.toString("base64"),
    protocol: negotiatedProtocol,
    encryption: "AES-256-GCM",
    hmac: "HMAC-SHA256",
    key_derivation: "HKDF-SHA256+X25519+ML-KEM-768",
    identity_signatures: {},
  };
  const proofBytes = computeHandshakeProof(
    sessionKey,
    response.session_id, response.kid, response.protocol,
    response.encryption, response.hmac, response.key_derivation,
    nonce,
  );
  response.proof = proofBytes.toString("base64");

  // ── Long-term identity signature (issue #99) ────────────────────────────
  // Covers the KEM output (serverX25519Pub, mlkemCiphertext) too, unlike
  // the HMAC proof above — see buildHandshakeIdentityTranscript()'s own
  // docstring for why that's required to actually defeat a two-sided MITM.
  if (identitySigner !== undefined) {
    const transcript = buildHandshakeIdentityTranscript({
      sessionId: response.session_id,
      kid: response.kid,
      protocol: response.protocol,
      encryption: response.encryption,
      hmacAlgorithm: response.hmac,
      keyDerivation: response.key_derivation,
      nonce,
      serverX25519PublicKey: serverX25519Pub,
      mlkemCiphertext,
    });
    response.identity_signatures = identitySigner.sign(transcript);
  }

  try {
    await sessionCache.put(sessionId, kid, sessionKey, direction);
  } catch (exc) {
    throw new PQCHandshakeError(
      `Error registering the session in the cache: ${(exc as Error).message}`,
    );
  }

  return response;
}

// ---------------------------------------------------------------------------
// Client-side: deriveSessionKeyClient() + verifyPqcHandshakeProof()
// ---------------------------------------------------------------------------

export function deriveSessionKeyClient(
  clientX25519PrivateKeyBytes: Buffer,
  clientMlkemSecretKeyBytes: Buffer,
  response: PQCHandshakeResponse,
  nonce: string,
): Buffer {
  const nonceBytes = Buffer.from(nonce, "base64");
  const serverX25519Pub = Buffer.from(response.server_x25519_public_key, "base64");
  const mlkemCt = Buffer.from(response.mlkem_ciphertext, "base64");

  const x25519Secret = x25519Exchange(clientX25519PrivateKeyBytes, serverX25519Pub);
  const mlkemSecret = mlkemDecap(clientMlkemSecretKeyBytes, mlkemCt);

  return deriveHybridKey(x25519Secret, mlkemSecret, nonceBytes);
}

/**
 * Verifies, on the client side, that the server derived the same
 * session_key AND that session_id, kid, protocol and the declared
 * algorithm fields were not altered in transit (issue #36).
 */
export function verifyPqcHandshakeProof(
  sessionKey: Buffer,
  nonce: string,
  response: PQCHandshakeResponse,
): boolean {
  const nonceBytes = Buffer.from(nonce, "base64");
  const expected = computeHandshakeProof(
    sessionKey,
    response.session_id, response.kid, response.protocol,
    response.encryption, response.hmac, response.key_derivation,
    nonceBytes,
  );
  const received = Buffer.from(response.proof, "base64");
  if (expected.length !== received.length) {
    return false;
  }
  return timingSafeEqual(expected, received);
}

/**
 * Verifies, on the client side, the server's long-term identity
 * signature over this response (issue #99) — closes the active-MITM
 * gap verifyPqcHandshakeProof() cannot close (see that function's and
 * buildHandshakeIdentityTranscript()'s docstrings for why).
 *
 * Unlike verifyPqcHandshakeProof(), this ALSO covers
 * serverX25519PublicKey and mlkemCiphertext — required for the
 * signature to mean anything against a two-sided MITM.
 *
 * Returns true if identityVerifier is undefined (nothing configured to
 * check against — caller decides via handshakeIdentityRequired()
 * whether that's acceptable) or if every signature it requires
 * verifies. Returns false if a verifier is configured and verification
 * fails, or if the response negotiated a protocol below 2.0 while a
 * verifier IS configured (a verifier being configured at all means
 * this client wants the authenticated scheme — a server that
 * negotiated the old one anyway is treated as suspicious, not merely
 * old).
 */
export function verifyPqcHandshakeIdentity(
  response: PQCHandshakeResponse,
  nonce: string,
  identityVerifier: HandshakeIdentityVerifier | undefined,
): boolean {
  if (identityVerifier === undefined) {
    return true;
  }
  if (response.protocol !== STLS_VERSION_2_0) {
    return false;
  }
  const nonceBytes = Buffer.from(nonce, "base64");
  const serverX25519Pub = Buffer.from(response.server_x25519_public_key, "base64");
  const mlkemCt = Buffer.from(response.mlkem_ciphertext, "base64");
  const transcript = buildHandshakeIdentityTranscript({
    sessionId: response.session_id,
    kid: response.kid,
    protocol: response.protocol,
    encryption: response.encryption,
    hmacAlgorithm: response.hmac,
    keyDerivation: response.key_derivation,
    nonce: nonceBytes,
    serverX25519PublicKey: serverX25519Pub,
    mlkemCiphertext: mlkemCt,
  });
  return identityVerifier.verify(transcript, response.identity_signatures);
}

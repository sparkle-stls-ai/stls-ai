/**
 * handshake-identity.smoke.ts
 * -----------------------------
 * Node mirror of python/stls-core/tests/test_stls_core_handshake_identity.py
 * (issue #99) — hybrid Ed25519 + ML-DSA-65 long-term handshake identity.
 *
 * Coverage:
 *   I01 — Ed25519 sign/verify round-trip
 *   I02 — Ed25519 verify rejects a tampered message
 *   I03 — Ed25519 verify rejects a wrong public key
 *   I04 — ML-DSA-65 sign/verify round-trip
 *   I05 — ML-DSA-65 verify rejects a tampered message
 *   I06 — buildHandshakeIdentityTranscript() is deterministic for the same inputs
 *   I07 — buildHandshakeIdentityTranscript() changes if any field changes
 *   I08 — StaticPinnedKeySigner needs at least one key
 *   I09 — StaticPinnedKeySigner signs with only the configured algorithm(s)
 *   I10 — StaticPinnedKeyVerifier: both configured -> both must verify (hybrid guarantee)
 *   I11 — StaticPinnedKeyVerifier: missing signature for a configured algorithm fails
 *   I12 — fromEnv() returns undefined when no env vars set
 *   I13 — fromEnv() round-trips through base64 env vars
 *   I14 — handshakeIdentityRequired() reads the env var correctly
 *   I15 — StaticPinnedKeyVerifier: tampered signature fails
 */

import assert from "node:assert/strict";
import {
  ed25519GenerateKeypair,
  ed25519Sign,
  ed25519Verify,
  mldsaGenerateKeypair,
  mldsaSign,
  mldsaVerify,
  buildHandshakeIdentityTranscript,
  StaticPinnedKeySigner,
  StaticPinnedKeyVerifier,
  handshakeIdentityRequired,
} from "../src/handshake-identity.js";
import {
  ENV_HANDSHAKE_IDENTITY_REQUIRED,
  ENV_HANDSHAKE_SIGNING_KEY_ED25519,
  ENV_HANDSHAKE_SIGNING_KEY_MLDSA,
  ENV_HANDSHAKE_TRUSTED_KEY_ED25519,
  ENV_HANDSHAKE_TRUSTED_KEY_MLDSA,
} from "../src/constants.js";

function sampleTranscript(overrides: Partial<Parameters<typeof buildHandshakeIdentityTranscript>[0]> = {}) {
  return buildHandshakeIdentityTranscript({
    sessionId: "sid-1",
    kid: "kid-1",
    protocol: "2.0",
    encryption: "AES-256-GCM",
    hmacAlgorithm: "HMAC-SHA256",
    keyDerivation: "HKDF-SHA256+X25519+ML-KEM-768",
    nonce: Buffer.from("0123456789abcdef0123456789abcdef", "hex"),
    serverX25519PublicKey: Buffer.alloc(32, 7),
    mlkemCiphertext: Buffer.alloc(16, 9),
    ...overrides,
  });
}

function withEnv(vars: Record<string, string | undefined>, fn: () => void): void {
  const saved: Record<string, string | undefined> = {};
  for (const key of Object.keys(vars)) {
    saved[key] = process.env[key];
    if (vars[key] === undefined) delete process.env[key];
    else process.env[key] = vars[key];
  }
  try {
    fn();
  } finally {
    for (const key of Object.keys(saved)) {
      if (saved[key] === undefined) delete process.env[key];
      else process.env[key] = saved[key];
    }
  }
}

// I01
{
  const { privateKey, publicKey } = ed25519GenerateKeypair();
  const msg = Buffer.from("hello");
  const sig = ed25519Sign(privateKey, msg);
  assert.equal(ed25519Verify(publicKey, msg, sig), true);
  console.log("OK: I01 Ed25519 sign/verify round-trip");
}

// I02
{
  const { privateKey, publicKey } = ed25519GenerateKeypair();
  const sig = ed25519Sign(privateKey, Buffer.from("hello"));
  assert.equal(ed25519Verify(publicKey, Buffer.from("goodbye"), sig), false);
  console.log("OK: I02 Ed25519 verify rejects a tampered message");
}

// I03
{
  const { privateKey } = ed25519GenerateKeypair();
  const { publicKey: otherPub } = ed25519GenerateKeypair();
  const sig = ed25519Sign(privateKey, Buffer.from("hello"));
  assert.equal(ed25519Verify(otherPub, Buffer.from("hello"), sig), false);
  console.log("OK: I03 Ed25519 verify rejects a wrong public key");
}

// I04
{
  const { publicKey, secretKey } = mldsaGenerateKeypair();
  const msg = Buffer.from("hello");
  const sig = mldsaSign(secretKey, msg);
  assert.equal(mldsaVerify(publicKey, msg, sig), true);
  console.log("OK: I04 ML-DSA-65 sign/verify round-trip");
}

// I05
{
  const { publicKey, secretKey } = mldsaGenerateKeypair();
  const sig = mldsaSign(secretKey, Buffer.from("hello"));
  assert.equal(mldsaVerify(publicKey, Buffer.from("goodbye"), sig), false);
  console.log("OK: I05 ML-DSA-65 verify rejects a tampered message");
}

// I06
{
  const t1 = sampleTranscript();
  const t2 = sampleTranscript();
  assert.ok(t1.equals(t2));
  console.log("OK: I06 buildHandshakeIdentityTranscript() is deterministic");
}

// I07
{
  const t1 = sampleTranscript();
  const t2 = sampleTranscript({ sessionId: "sid-2" });
  assert.ok(!t1.equals(t2));
  console.log("OK: I07 buildHandshakeIdentityTranscript() changes with its inputs");
}

// I08
{
  assert.throws(() => new StaticPinnedKeySigner({}));
  console.log("OK: I08 StaticPinnedKeySigner needs at least one key");
}

// I09
{
  const { privateKey } = ed25519GenerateKeypair();
  const signer = new StaticPinnedKeySigner({ ed25519PrivateKey: privateKey });
  const sigs = signer.sign(sampleTranscript());
  assert.ok(sigs.ed25519);
  assert.equal(sigs.mldsa65, undefined);
  console.log("OK: I09 StaticPinnedKeySigner signs only configured algorithms");
}

// I10
{
  const ed = ed25519GenerateKeypair();
  const mldsa = mldsaGenerateKeypair();
  const signer = new StaticPinnedKeySigner({
    ed25519PrivateKey: ed.privateKey,
    mldsaSecretKey: mldsa.secretKey,
  });
  const verifier = new StaticPinnedKeyVerifier({
    ed25519PublicKey: ed.publicKey,
    mldsaPublicKey: mldsa.publicKey,
  });
  const transcript = sampleTranscript();
  const sigs = signer.sign(transcript);
  assert.equal(verifier.verify(transcript, sigs), true);

  // Drop one signature -> hybrid verifier must fail, not partially pass.
  const partial = { ...sigs };
  delete partial.mldsa65;
  assert.equal(verifier.verify(transcript, partial), false);
  console.log("OK: I10 StaticPinnedKeyVerifier requires BOTH configured algorithms");
}

// I11
{
  const ed = ed25519GenerateKeypair();
  const verifier = new StaticPinnedKeyVerifier({ ed25519PublicKey: ed.publicKey });
  assert.equal(verifier.verify(sampleTranscript(), {}), false);
  console.log("OK: I11 missing signature for a configured algorithm fails");
}

// I12
{
  withEnv(
    {
      [ENV_HANDSHAKE_SIGNING_KEY_ED25519]: undefined,
      [ENV_HANDSHAKE_SIGNING_KEY_MLDSA]: undefined,
      [ENV_HANDSHAKE_TRUSTED_KEY_ED25519]: undefined,
      [ENV_HANDSHAKE_TRUSTED_KEY_MLDSA]: undefined,
    },
    () => {
      assert.equal(StaticPinnedKeySigner.fromEnv(), undefined);
      assert.equal(StaticPinnedKeyVerifier.fromEnv(), undefined);
    },
  );
  console.log("OK: I12 fromEnv() returns undefined when unset");
}

// I13
{
  const ed = ed25519GenerateKeypair();
  withEnv(
    {
      [ENV_HANDSHAKE_SIGNING_KEY_ED25519]: ed.privateKey.toString("base64"),
      [ENV_HANDSHAKE_TRUSTED_KEY_ED25519]: ed.publicKey.toString("base64"),
    },
    () => {
      const signer = StaticPinnedKeySigner.fromEnv();
      const verifier = StaticPinnedKeyVerifier.fromEnv();
      assert.ok(signer);
      assert.ok(verifier);
      const transcript = sampleTranscript();
      assert.equal(verifier!.verify(transcript, signer!.sign(transcript)), true);
    },
  );
  console.log("OK: I13 fromEnv() round-trips through base64 env vars");
}

// I14
{
  withEnv({ [ENV_HANDSHAKE_IDENTITY_REQUIRED]: undefined }, () => {
    assert.equal(handshakeIdentityRequired(), false);
  });
  withEnv({ [ENV_HANDSHAKE_IDENTITY_REQUIRED]: "true" }, () => {
    assert.equal(handshakeIdentityRequired(), true);
  });
  withEnv({ [ENV_HANDSHAKE_IDENTITY_REQUIRED]: "FALSE" }, () => {
    assert.equal(handshakeIdentityRequired(), false);
  });
  console.log("OK: I14 handshakeIdentityRequired() reads the env var correctly");
}

// I15
{
  const ed = ed25519GenerateKeypair();
  const verifier = new StaticPinnedKeyVerifier({ ed25519PublicKey: ed.publicKey });
  const transcript = sampleTranscript();
  const sig = ed25519Sign(ed.privateKey, transcript);
  const tampered = Buffer.from(sig);
  tampered[0] ^= 0xff;
  assert.equal(verifier.verify(transcript, { ed25519: tampered.toString("base64") }), false);
  console.log("OK: I15 StaticPinnedKeyVerifier rejects a tampered signature");
}

console.log("ALL HANDSHAKE-IDENTITY SMOKE CHECKS PASSED");

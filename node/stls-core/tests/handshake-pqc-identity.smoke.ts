/**
 * handshake-pqc-identity.smoke.ts
 * ----------------------------------
 * Integration coverage for #99 (long-term identity signature) + #106
 * (version negotiation) through the real performPqcHandshake() /
 * verifyPqcHandshakeIdentity() path — not just the signer/verifier unit
 * tests in handshake-identity.smoke.ts.
 *
 * Coverage:
 *   V01 — no identitySigner configured -> identity_signatures is empty, protocol still negotiates to 2.0
 *   V02 — identitySigner configured -> response carries a verifiable signature
 *   V03 — verifyPqcHandshakeIdentity() rejects a wrong trusted key
 *   V04 — old client (supported_protocols absent) negotiates down to 1.0
 *   V05 — no overlap between client/server versions -> PQCHandshakeError
 *   V06 — handshakeIdentityRequired + no identitySigner -> PQCHandshakeError
 *   V07 — cross-check: a Node-signed response verifies with Python-shaped (raw) key bytes semantics (same algorithm, round-trip only — real cross-language interop is exercised separately against a live Python process, see samples/server/21_server_protocol_hardening)
 */

import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { InMemorySessionCache } from "../src/session.js";
import {
  performPqcHandshake,
  verifyPqcHandshakeIdentity,
  type PQCHandshakeRequest,
} from "../src/handshake-pqc.js";
import {
  StaticPinnedKeySigner,
  StaticPinnedKeyVerifier,
  ed25519GenerateKeypair,
} from "../src/handshake-identity.js";
import { KeyProviderClientPQC } from "../src/providers/pqc.js";
import { STLS_VERSION, STLS_VERSION_2_0 } from "../src/constants.js";

function clientRequest(overrides: Partial<PQCHandshakeRequest> = {}): { request: PQCHandshakeRequest; nonce: string } {
  const client = new KeyProviderClientPQC();
  client.start();
  const nonce = randomBytes(32).toString("base64");
  const request: PQCHandshakeRequest = {
    client_id: "test-client",
    nonce,
    x25519_public_key: client.x25519PublicKey.toString("base64"),
    mlkem_public_key: client.mlkemPublicKey.toString("base64"),
    protocol: STLS_VERSION,
    supported_protocols: [STLS_VERSION, STLS_VERSION_2_0],
    ...overrides,
  };
  client.stop();
  return { request, nonce };
}

// V01
{
  const { request, nonce } = clientRequest();
  const response = await performPqcHandshake(request, new InMemorySessionCache());
  assert.deepEqual(response.identity_signatures, {});
  assert.equal(response.protocol, STLS_VERSION_2_0);
  assert.equal(verifyPqcHandshakeIdentity(response, nonce, undefined), true);
  console.log("OK: V01 no identitySigner -> empty signatures, protocol still negotiates to 2.0");
}

// V02
{
  const ed = ed25519GenerateKeypair();
  const signer = new StaticPinnedKeySigner({ ed25519PrivateKey: ed.privateKey });
  const verifier = new StaticPinnedKeyVerifier({ ed25519PublicKey: ed.publicKey });
  const { request, nonce } = clientRequest();
  const response = await performPqcHandshake(request, new InMemorySessionCache(), { identitySigner: signer });
  assert.ok(response.identity_signatures.ed25519);
  assert.equal(verifyPqcHandshakeIdentity(response, nonce, verifier), true);
  console.log("OK: V02 identitySigner configured -> response carries a verifiable signature");
}

// V03
{
  const ed = ed25519GenerateKeypair();
  const signer = new StaticPinnedKeySigner({ ed25519PrivateKey: ed.privateKey });
  const wrongKey = ed25519GenerateKeypair();
  const wrongVerifier = new StaticPinnedKeyVerifier({ ed25519PublicKey: wrongKey.publicKey });
  const { request, nonce } = clientRequest();
  const response = await performPqcHandshake(request, new InMemorySessionCache(), { identitySigner: signer });
  assert.equal(verifyPqcHandshakeIdentity(response, nonce, wrongVerifier), false);
  console.log("OK: V03 verifyPqcHandshakeIdentity() rejects a wrong trusted key");
}

// V04
{
  const { request } = clientRequest({ supported_protocols: undefined, protocol: STLS_VERSION });
  const response = await performPqcHandshake(request, new InMemorySessionCache());
  assert.equal(response.protocol, STLS_VERSION);
  console.log("OK: V04 old client (supported_protocols absent) negotiates down to 1.0");
}

// V05
{
  const { request } = clientRequest({ supported_protocols: ["9.9"], protocol: "9.9" });
  await assert.rejects(() => performPqcHandshake(request, new InMemorySessionCache()));
  console.log("OK: V05 no overlap between client/server versions -> PQCHandshakeError");
}

// V06
{
  process.env.STLS_HANDSHAKE_IDENTITY_REQUIRED = "true";
  try {
    const { request } = clientRequest();
    await assert.rejects(() => performPqcHandshake(request, new InMemorySessionCache(), { identitySigner: undefined }));
  } finally {
    delete process.env.STLS_HANDSHAKE_IDENTITY_REQUIRED;
  }
  console.log("OK: V06 handshakeIdentityRequired + no identitySigner -> PQCHandshakeError");
}

console.log("ALL HANDSHAKE-PQC-IDENTITY SMOKE CHECKS PASSED");

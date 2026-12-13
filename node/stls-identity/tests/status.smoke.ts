/**
 * status.smoke.ts
 * ----------------
 * Node mirror of python/stls-identity/tests/test_status_list_redis.py +
 * test_status_fetch.py. The Redis-backed tests need a real Redis (same
 * reasoning as the Python suite: the Lua atomic-bit-set script and
 * SETBIT/GETBIT semantics can't be faithfully exercised by an in-memory
 * stub) — skipped with a clear message if TEST_REDIS_URL isn't set.
 *
 * The fetchStatusBit() SSRF-guard tests (issue #101) need no Redis and
 * always run: they use a real public hostname (example.com) so DNS
 * resolution and the guard's address checks are genuinely exercised,
 * with the HTTP layer itself faked via an injected `requestFn` — a
 * real loopback HTTP server, as this file used before #101, is no
 * longer usable here since the guard now rejects loopback addresses by
 * design.
 */

import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { gzipSync } from "node:zlib";
import { createClient } from "redis";
import { ed25519 } from "@noble/curves/ed25519.js";
import {
  StatusListManager,
  fetchStatusBit,
  fetchRemoteCredentialStatus,
  isPublicAddress,
  assertHostResolvesToPublicAddress,
  type StatusListKeyResolver,
} from "../src/status.js";
import { signCredentialPayload } from "../src/signing.js";
import { toPydanticIsoString, type CredentialProof, type StatusListCredential, type VerifiableCredential } from "../src/models.js";

const SAFE_URL = "https://example.com/status-list";
const VM_ID = "did:web:ga.example#key-1";

class FakeClientRequest extends EventEmitter {
  destroy(): void {}
  end(): void {}
}

/** Builds a requestFn that never touches the network, responding as scripted. */
function fakeRequestFn(statusCode: number, body: Buffer | Buffer[]) {
  const chunks = Array.isArray(body) ? body : [body];
  return (_options: unknown, callback: (res: EventEmitter & { statusCode: number; resume: () => void }) => void) => {
    const req = new FakeClientRequest();
    const res = Object.assign(new EventEmitter(), { statusCode, resume: () => {} }) as EventEmitter & {
      statusCode: number;
      resume: () => void;
    };
    queueMicrotask(() => {
      callback(res);
      queueMicrotask(() => {
        for (const chunk of chunks) res.emit("data", chunk);
        res.emit("end");
      });
    });
    return req as unknown as ReturnType<typeof import("node:https").request>;
  };
}

function gzipBase64(buf: Buffer): string {
  return gzipSync(buf).toString("base64url");
}

/** Builds a genuinely signed StatusListCredential body, as a fakeRequestFn's response (issue #113). */
function signedStatusListBody(options: {
  signingKey: Uint8Array;
  encodedList: string;
  validFrom?: Date;
  verificationMethod?: string;
}): Buffer {
  const withoutProof: Omit<StatusListCredential, "proof"> = {
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    id: SAFE_URL,
    type: ["VerifiableCredential", "BitstringStatusListCredential"],
    issuer: "did:web:ga.example",
    validFrom: toPydanticIsoString(options.validFrom ?? new Date()),
    statusPurpose: "revocation",
    encodedList: options.encodedList,
  };
  const proofValue = signCredentialPayload(withoutProof, options.signingKey);
  const proof: CredentialProof = {
    type: "DataIntegrityProof",
    cryptosuite: "eddsa-jcs-2022",
    created: toPydanticIsoString(new Date()),
    verificationMethod: options.verificationMethod ?? VM_ID,
    proofPurpose: "assertionMethod",
    proofValue,
  };
  return Buffer.from(JSON.stringify({ ...withoutProof, proof }));
}

// --- fetchStatusBit() SSRF-guard tests (issue #101) — always run ------

// T10 — isPublicAddress() rejects loopback/private/metadata/multicast,
// accepts a real public address
{
  assert.equal(isPublicAddress("127.0.0.1"), false);
  assert.equal(isPublicAddress("169.254.169.254"), false);
  assert.equal(isPublicAddress("10.1.2.3"), false);
  assert.equal(isPublicAddress("::1"), false);
  assert.equal(isPublicAddress("fe80::1"), false);
  assert.equal(isPublicAddress("8.8.8.8"), true);
  console.log("OK: T10 isPublicAddress() blocklist");
}

// T11 — assertHostResolvesToPublicAddress() rejects loopback/localhost
// BEFORE any request is made
{
  await assert.rejects(() => assertHostResolvesToPublicAddress("localhost"));
  await assert.rejects(() => assertHostResolvesToPublicAddress("127.0.0.1"));
  console.log("OK: T11 assertHostResolvesToPublicAddress() rejects non-public hosts");
}

// T12 — fetchStatusBit() rejects a non-https scheme before any request
{
  const requestFn = fakeRequestFn(200, Buffer.from("{}"));
  let called = false;
  const tripwire = ((...args: Parameters<typeof requestFn>) => {
    called = true;
    return requestFn(...args);
  }) as typeof requestFn;
  await assert.rejects(() => fetchStatusBit("http://example.com/status-list", 0, { requestFn: tripwire }));
  assert.equal(called, false);
  console.log("OK: T12 fetchStatusBit() rejects non-https scheme without ever calling requestFn");
}

// T13 — fetchStatusBit() rejects a loopback URL before any request
{
  const requestFn = fakeRequestFn(200, Buffer.from("{}"));
  let called = false;
  const tripwire = ((...args: Parameters<typeof requestFn>) => {
    called = true;
    return requestFn(...args);
  }) as typeof requestFn;
  await assert.rejects(() => fetchStatusBit("https://127.0.0.1/status-list", 0, { requestFn: tripwire }));
  assert.equal(called, false);
  console.log("OK: T13 fetchStatusBit() rejects loopback host without ever calling requestFn");
}

// T14 — fetchStatusBit() rejects a redirect instead of following it
{
  const requestFn = fakeRequestFn(302, Buffer.from(""));
  await assert.rejects(() => fetchStatusBit(SAFE_URL, 0, { requestFn }));
  console.log("OK: T14 fetchStatusBit() rejects a redirect instead of following it");
}

// T15 — fetchStatusBit() rejects an oversized response
{
  const oversized = Buffer.alloc(10 * 1024 * 1024 + 1, 0x20);
  const requestFn = fakeRequestFn(200, [oversized]);
  await assert.rejects(() => fetchStatusBit(SAFE_URL, 0, { requestFn }));
  console.log("OK: T15 fetchStatusBit() rejects an oversized response");
}

// T16 — fetchStatusBit() rejects a response with a missing encodedList
{
  const requestFn = fakeRequestFn(200, Buffer.from(JSON.stringify({})));
  await assert.rejects(() => fetchStatusBit(SAFE_URL, 0, { requestFn }));
  console.log("OK: T16 fetchStatusBit() rejects a missing encodedList");
}

// T17 — fetchStatusBit() happy path: correctly decodes a set and an
// unset bit, and a bit beyond the bitstring's length, through the
// faked HTTP layer
{
  const raw = Buffer.alloc(13, 0); // 100 bits' worth, byte 12 = index 96-103
  raw[0] |= 1 << (7 - 5); // bit 5 set
  raw[12] |= 1 << (7 - 4); // bit 100 set
  const encodedList = gzipBase64(raw);
  const requestFn = fakeRequestFn(200, Buffer.from(JSON.stringify({ encodedList })));

  assert.equal(await fetchStatusBit(SAFE_URL, 5, { requestFn }), true);
  assert.equal(await fetchStatusBit(SAFE_URL, 100, { requestFn }), true);
  assert.equal(await fetchStatusBit(SAFE_URL, 6, { requestFn }), false);
  assert.equal(await fetchStatusBit(SAFE_URL, 9999, { requestFn }), false);
  console.log("OK: T17 fetchStatusBit() decodes set/unset/out-of-range bits via faked transport");
}

// --- fetchStatusBit()/fetchRemoteCredentialStatus() keyResolver — authenticated fetch (issue #113) ---

const signerKey = ed25519.keygen();
const otherKey = ed25519.keygen();
const trustedResolver: StatusListKeyResolver = async (vmId) => (vmId === VM_ID ? signerKey.publicKey : null);

function bitSetRaw(): Buffer {
  const raw = Buffer.alloc(1, 0);
  raw[0] |= 1 << (7 - 5); // bit 5 set
  return raw;
}

// T18 — fetchStatusBit() with keyResolver accepts a genuine signature
{
  const encodedList = gzipBase64(bitSetRaw());
  const body = signedStatusListBody({ signingKey: signerKey.secretKey, encodedList });
  const requestFn = fakeRequestFn(200, body);
  assert.equal(await fetchStatusBit(SAFE_URL, 5, { requestFn, keyResolver: trustedResolver }), true);
  assert.equal(await fetchStatusBit(SAFE_URL, 6, { requestFn, keyResolver: trustedResolver }), false);
  console.log("OK: T18 fetchStatusBit() with keyResolver accepts a genuine signature");
}

// T19 — fetchStatusBit() with keyResolver rejects an unsigned document
{
  const encodedList = gzipBase64(bitSetRaw());
  const requestFn = fakeRequestFn(200, Buffer.from(JSON.stringify({ encodedList })));
  await assert.rejects(() => fetchStatusBit(SAFE_URL, 5, { requestFn, keyResolver: trustedResolver }));
  console.log("OK: T19 fetchStatusBit() with keyResolver rejects an unsigned document");
}

// T20 — fetchStatusBit() with keyResolver rejects an unknown signer
{
  const encodedList = gzipBase64(bitSetRaw());
  const body = signedStatusListBody({ signingKey: signerKey.secretKey, encodedList, verificationMethod: "did:web:someone-else#key-1" });
  const requestFn = fakeRequestFn(200, body);
  await assert.rejects(() => fetchStatusBit(SAFE_URL, 5, { requestFn, keyResolver: trustedResolver }));
  console.log("OK: T20 fetchStatusBit() with keyResolver rejects an unknown signer");
}

// T21 — fetchStatusBit() with keyResolver rejects a wrong key
{
  const encodedList = gzipBase64(bitSetRaw());
  const body = signedStatusListBody({ signingKey: otherKey.secretKey, encodedList }); // signed with the WRONG key, under VM_ID
  const requestFn = fakeRequestFn(200, body);
  await assert.rejects(() => fetchStatusBit(SAFE_URL, 5, { requestFn, keyResolver: trustedResolver }));
  console.log("OK: T21 fetchStatusBit() with keyResolver rejects a wrong key");
}

// T22 — fetchStatusBit() with keyResolver rejects tampered bits (genuine
// signature, but encodedList swapped out after signing)
{
  const signedEncodedList = gzipBase64(bitSetRaw());
  const body = signedStatusListBody({ signingKey: signerKey.secretKey, encodedList: signedEncodedList });
  const tampered = JSON.parse(body.toString("utf-8"));
  tampered.encodedList = gzipBase64(Buffer.alloc(1, 0xff)); // different bits, same proof
  const requestFn = fakeRequestFn(200, Buffer.from(JSON.stringify(tampered)));
  await assert.rejects(() => fetchStatusBit(SAFE_URL, 5, { requestFn, keyResolver: trustedResolver }));
  console.log("OK: T22 fetchStatusBit() with keyResolver rejects tampered bits");
}

// T23 — fetchStatusBit() WITHOUT keyResolver ignores the signature entirely (unchanged default)
{
  const encodedList = gzipBase64(bitSetRaw());
  const body = signedStatusListBody({ signingKey: otherKey.secretKey, encodedList }); // signed by an untrusted key
  const requestFn = fakeRequestFn(200, body);
  assert.equal(await fetchStatusBit(SAFE_URL, 5, { requestFn }), true);
  console.log("OK: T23 fetchStatusBit() without keyResolver ignores signature entirely");
}

// T24 — fetchRemoteCredentialStatus() uses the issuer's signed validFrom when verified
{
  const encodedList = gzipBase64(bitSetRaw());
  const oldValidFrom = new Date(Date.now() - 60 * 60 * 1000); // 1h in the past
  const body = signedStatusListBody({ signingKey: signerKey.secretKey, encodedList, validFrom: oldValidFrom });
  const requestFn = fakeRequestFn(200, body);
  const credential = {
    credentialStatus: { statusListCredential: SAFE_URL, statusListIndex: 5 },
  } as VerifiableCredential;
  const { fetchTime, isRevoked } = await fetchRemoteCredentialStatus(credential, {
    requestFn,
    keyResolver: trustedResolver,
  });
  assert.equal(isRevoked, true);
  assert.equal(fetchTime.toISOString(), oldValidFrom.toISOString());
  console.log("OK: T24 fetchRemoteCredentialStatus() uses issuer's signed validFrom when verified");
}

// T25 — fetchRemoteCredentialStatus() WITHOUT keyResolver uses now() (unchanged default)
{
  const encodedList = gzipBase64(bitSetRaw());
  const requestFn = fakeRequestFn(200, Buffer.from(JSON.stringify({ encodedList })));
  const credential = {
    credentialStatus: { statusListCredential: SAFE_URL, statusListIndex: 5 },
  } as VerifiableCredential;
  const before = Date.now();
  const { fetchTime, isRevoked } = await fetchRemoteCredentialStatus(credential, { requestFn });
  assert.equal(isRevoked, true);
  assert.ok(fetchTime.getTime() >= before);
  console.log("OK: T25 fetchRemoteCredentialStatus() without keyResolver uses now()");
}

const url = process.env.TEST_REDIS_URL;

if (!url) {
  console.log("SKIP: status.smoke.ts (TEST_REDIS_URL not set)");
} else {
  const client = createClient({ url });
  await client.connect();
  const authorityId = `test-authority-${Date.now()}`;
  const manager = new StatusListManager(client, authorityId);

  // T01 — allocateIndex() is monotonically increasing from 0
  {
    const i0 = await manager.allocateIndex();
    const i1 = await manager.allocateIndex();
    const i2 = await manager.allocateIndex();
    assert.deepEqual([i0, i1, i2], [0, 1, 2]);
    console.log("OK: T01 allocateIndex() increments from 0");
  }

  // T02 — isRevoked() is false before revoke(), true after
  {
    assert.equal(await manager.isRevoked(5), false);
    await manager.revoke(5);
    assert.equal(await manager.isRevoked(5), true);
    console.log("OK: T02 revoke()/isRevoked() round-trip");
  }

  // T03 — revoke() grows the bitstring correctly for a high index
  // (exercises the Lua script's math.floor(index/8) SETRANGE growth path)
  {
    await manager.revoke(100);
    assert.equal(await manager.isRevoked(100), true);
    // bits other than the ones explicitly set must remain 0
    assert.equal(await manager.isRevoked(99), false);
    assert.equal(await manager.isRevoked(101), false);
    console.log("OK: T03 revoke() grows the bitstring for a high index");
  }

  // T04 — publish() produces a gzip+base64url bitstring that
  // fetchStatusBit() decodes correctly for both a set and an unset bit.
  // Transport is faked (see T10-T17 above) rather than a real loopback
  // HTTP server, which the SSRF guard added in #101 now rejects.
  {
    const { encodedList } = await manager.publish();
    const requestFn = fakeRequestFn(200, Buffer.from(JSON.stringify({ encodedList })));

    assert.equal(await fetchStatusBit(SAFE_URL, 5, { requestFn }), true); // revoked in T02
    assert.equal(await fetchStatusBit(SAFE_URL, 100, { requestFn }), true); // revoked in T03
    assert.equal(await fetchStatusBit(SAFE_URL, 6, { requestFn }), false); // never touched
    assert.equal(await fetchStatusBit(SAFE_URL, 9999, { requestFn }), false); // beyond the bitstring's length
    console.log("OK: T04 publish() + fetchStatusBit() round-trip via faked transport");
  }

  // Clean up only the two keys this test created — never flush the
  // whole DB, which could be a shared dev Redis with unrelated data.
  await client.del([
    `stls:identity:statuslist:${authorityId}`,
    `stls:identity:statuslist:${authorityId}:next_index`,
  ]);
  await client.quit();
}

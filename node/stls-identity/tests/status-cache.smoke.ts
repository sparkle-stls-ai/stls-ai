/**
 * status-cache.smoke.ts
 * -----------------------
 * Node mirror of python/stls-identity/tests/test_status_cache.py:
 * CachedStatusResolver / StatusCacheBase (issue #84) — caches
 * fetchRemoteCredentialStatus()'s result for 60s by default, strictly
 * below MRI_SECONDS (300s, status.ts), and supports active eviction on
 * revoke so IdentityManager.revoke()/DelegationManager.revoke() don't
 * leave a verifier reading a pre-revocation cache hit for up to the
 * full TTL.
 */

import assert from "node:assert/strict";
import { ed25519 } from "@noble/curves/ed25519.js";
import {
  CachedStatusResolver,
  DEFAULT_STATUS_CACHE_TTL_SECONDS,
  InMemoryStatusCache,
  StatusCacheFactory,
  statusCacheKey,
} from "../src/status-cache.js";
import { MRI_SECONDS } from "../src/status.js";
import { IdentityManager, type StatusListManagerLike } from "../src/issuer.js";
import { DelegationManager } from "../src/delegation.js";
import type { NetworkAuthorityCredential, OperationalCredential } from "../src/models.js";

const URL_ = "https://ga.example/identity/status-list";

function credential(index: number): NetworkAuthorityCredential {
  return {
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    id: `urn:uuid:cred-${index}`,
    type: ["VerifiableCredential", "NetworkAuthorityCredential"],
    schemaVersion: "1.0",
    issuer: "did:web:ga.example",
    validFrom: new Date().toISOString(),
    credentialSubject: { id: "did:web:ga.example:agents:a", clientId: "a", roles: [] },
    credentialStatus: {
      id: `${URL_}#${index}`,
      type: "BitstringStatusListEntry",
      statusPurpose: "revocation",
      statusListIndex: index,
      statusListCredential: URL_,
    },
  };
}

class InMemoryStatusListManager implements StatusListManagerLike {
  private next = 0;
  private revoked = new Set<number>();
  async allocateIndex(): Promise<number> {
    return this.next++;
  }
  async revoke(index: number): Promise<void> {
    this.revoked.add(index);
  }
  async isRevoked(index: number): Promise<boolean> {
    return this.revoked.has(index);
  }
}

function resetEnv() {
  delete process.env.STATUS_CACHE_BACKEND;
  delete process.env.STATUS_CACHE_TTL;
  StatusCacheFactory.resetMemorySingleton();
}

// ---------------------------------------------------------------------------
// InMemoryStatusCache — primitive behavior
// ---------------------------------------------------------------------------

// T01 — round trip
{
  const cache = new InMemoryStatusCache();
  const now = new Date();
  assert.equal(await cache.get("k"), null);
  await cache.put("k", { fetchTime: now, isRevoked: false }, 60);
  assert.deepEqual(await cache.get("k"), { fetchTime: now, isRevoked: false });
  console.log("OK: T01 InMemoryStatusCache round trip");
}

// T02 — zero TTL is a no-op
{
  const cache = new InMemoryStatusCache();
  await cache.put("k", { fetchTime: new Date(), isRevoked: true }, 0);
  assert.equal(await cache.get("k"), null);
  console.log("OK: T02 InMemoryStatusCache zero TTL is a no-op");
}

// T03 — evict removes the entry; evicting an absent key is a no-op
{
  const cache = new InMemoryStatusCache();
  await cache.put("k", { fetchTime: new Date(), isRevoked: false }, 60);
  await cache.evict("k");
  assert.equal(await cache.get("k"), null);
  await cache.evict("absent"); // must not throw
  console.log("OK: T03 InMemoryStatusCache evict removes the entry, no-op on absent key");
}

// T04 — statusCacheKey matches a credential's own fields
{
  const cred = credential(7);
  assert.equal(
    statusCacheKey(cred.credentialStatus.statusListCredential, cred.credentialStatus.statusListIndex),
    `${URL_}#7`,
  );
  console.log("OK: T04 statusCacheKey matches credential fields");
}

// ---------------------------------------------------------------------------
// StatusCacheFactory — memory backend is a process-wide singleton
// ---------------------------------------------------------------------------

// T05 — memory backend singleton
{
  resetEnv();
  const first = StatusCacheFactory.build();
  const second = StatusCacheFactory.build();
  assert.equal(first, second);
  resetEnv();
  console.log("OK: T05 StatusCacheFactory memory backend is a singleton");
}

// T06 — unknown backend throws
{
  process.env.STATUS_CACHE_BACKEND = "carrier-pigeon";
  assert.throws(() => StatusCacheFactory.build());
  resetEnv();
  console.log("OK: T06 StatusCacheFactory rejects unknown backend");
}

// ---------------------------------------------------------------------------
// CachedStatusResolver
// ---------------------------------------------------------------------------

// T07 — second call is served from cache, not re-invoking the resolver
{
  const calls: string[] = [];
  const resolver = async (c: NetworkAuthorityCredential) => {
    calls.push(c.id);
    return { fetchTime: new Date(), isRevoked: false };
  };
  const cached = new CachedStatusResolver(resolver, { cache: new InMemoryStatusCache(), ttlSeconds: 60 });
  const cred = credential(1);

  await cached.call(cred);
  await cached.call(cred);

  assert.deepEqual(calls, [cred.id], "second call must be served from cache, not re-invoke the resolver");
  console.log("OK: T07 CachedStatusResolver hits cache on second call");
}

// T08 — different index is a separate cache entry
{
  const calls: number[] = [];
  const resolver = async (c: NetworkAuthorityCredential) => {
    calls.push(c.credentialStatus.statusListIndex);
    return { fetchTime: new Date(), isRevoked: false };
  };
  const cached = new CachedStatusResolver(resolver, { cache: new InMemoryStatusCache(), ttlSeconds: 60 });
  await cached.call(credential(1));
  await cached.call(credential(2));
  assert.deepEqual(calls, [1, 2]);
  console.log("OK: T08 CachedStatusResolver treats a different index as a separate entry");
}

// T09 — TTL defaults to 60s
{
  resetEnv();
  const resolver = async () => ({ fetchTime: new Date(), isRevoked: false });
  const cached = new CachedStatusResolver(resolver, { cache: new InMemoryStatusCache() });
  assert.equal((cached as any).ttlSeconds, DEFAULT_STATUS_CACHE_TTL_SECONDS);
  assert.equal(DEFAULT_STATUS_CACHE_TTL_SECONDS, 60);
  console.log("OK: T09 CachedStatusResolver TTL defaults to 60s");
}

// T10 — TTL is clamped strictly below MRI_SECONDS
{
  const resolver = async () => ({ fetchTime: new Date(), isRevoked: false });
  const cached = new CachedStatusResolver(resolver, { cache: new InMemoryStatusCache(), ttlSeconds: MRI_SECONDS });
  assert.equal((cached as any).ttlSeconds, MRI_SECONDS - 1);
  console.log("OK: T10 CachedStatusResolver clamps TTL below MRI_SECONDS");
}

// T11 — evict() forces a fresh fetch
{
  const calls: number[] = [];
  const resolver = async () => {
    calls.push(1);
    return { fetchTime: new Date(), isRevoked: false };
  };
  const cache = new InMemoryStatusCache();
  const cached = new CachedStatusResolver(resolver, { cache, ttlSeconds: 60 });
  const cred = credential(3);

  await cached.call(cred);
  await cached.evict(cred.credentialStatus.statusListCredential, cred.credentialStatus.statusListIndex);
  await cached.call(cred);

  assert.equal(calls.length, 2, "a lookup right after eviction must re-invoke the resolver, not hit a stale cache entry");
  console.log("OK: T11 CachedStatusResolver evict() forces a fresh fetch");
}

// T12 — end to end: cached "not revoked", revoked, then evicted
{
  const revokedFlag = { value: false };
  const resolver = async () => ({ fetchTime: new Date(), isRevoked: revokedFlag.value });

  const cache = new InMemoryStatusCache();
  const cached = new CachedStatusResolver(resolver, { cache, ttlSeconds: 60 });
  const cred = credential(4);

  let { isRevoked } = await cached.call(cred);
  assert.equal(isRevoked, false);

  revokedFlag.value = true; // the real status list bit has flipped...
  ({ isRevoked } = await cached.call(cred));
  assert.equal(isRevoked, false, "still serving the pre-revocation cache hit, as expected before eviction");

  await cached.evict(cred.credentialStatus.statusListCredential, cred.credentialStatus.statusListIndex);
  ({ isRevoked } = await cached.call(cred));
  assert.equal(isRevoked, true);
  console.log("OK: T12 CachedStatusResolver reflects the revoked result once evicted");
}

// ---------------------------------------------------------------------------
// Active eviction wired into IdentityManager.revoke() / DelegationManager.revoke()
// ---------------------------------------------------------------------------

// T13 — IdentityManager.revoke() evicts the shared status cache
{
  const authority = ed25519.keygen();
  const statusCache = new InMemoryStatusCache();
  const statusListManager = new InMemoryStatusListManager();
  const issuer = new IdentityManager({
    governingAuthorityDid: "did:web:ga.example",
    signingKey: authority.secretKey,
    signingVerificationMethodId: "did:web:ga.example#key-1",
    statusListManager,
    statusListPublishUrl: URL_,
    auditHook: async () => {},
    statusCache,
  });

  const cred = await issuer.issueIdentityCredential({ agentDid: "did:web:ga.example:agents:a", clientId: "a" });
  const key = statusCacheKey(cred.credentialStatus.statusListCredential, cred.credentialStatus.statusListIndex);
  await statusCache.put(key, { fetchTime: new Date(), isRevoked: false }, 60);
  assert.notEqual(await statusCache.get(key), null);

  await issuer.revoke(cred);

  assert.equal(await statusCache.get(key), null, "revoke() must evict the cache entry, not just flip the status-list bit");
  console.log("OK: T13 IdentityManager.revoke() evicts the shared status cache");
}

// T14 — statusCache is optional: revoke() without one must not throw
{
  const authority = ed25519.keygen();
  const issuer = new IdentityManager({
    governingAuthorityDid: "did:web:ga.example",
    signingKey: authority.secretKey,
    signingVerificationMethodId: "did:web:ga.example#key-1",
    statusListManager: new InMemoryStatusListManager(),
    statusListPublishUrl: URL_,
    auditHook: async () => {},
  });
  const cred = await issuer.issueIdentityCredential({ agentDid: "did:web:ga.example:agents:a", clientId: "a" });
  await issuer.revoke(cred); // must not throw
  console.log("OK: T14 IdentityManager.revoke() without a statusCache does not throw");
}

// T15 — DelegationManager.revoke() evicts the shared status cache
{
  const grantor = ed25519.keygen();
  const grantorDid = "did:web:ga.example:agents:grantor";

  const statusCache = new InMemoryStatusCache();
  const delegation = new DelegationManager({
    grantorDid,
    grantorSigningKey: grantor.secretKey,
    grantorVerificationMethodId: `${grantorDid}#key-1`,
    statusListManager: new InMemoryStatusListManager(),
    statusListPublishUrl: URL_,
    auditHook: async () => {},
    statusCache,
  });

  const grantorIdentityCredential: NetworkAuthorityCredential = {
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    id: "urn:uuid:grantor-identity",
    type: ["VerifiableCredential", "NetworkAuthorityCredential"],
    schemaVersion: "1.0",
    issuer: "did:web:ga.example",
    validFrom: new Date(Date.now() - 60_000).toISOString(),
    credentialSubject: { id: grantorDid, clientId: "grantor-agent", roles: ["grantor"] },
    credentialStatus: {
      id: `${URL_}#0`,
      type: "BitstringStatusListEntry",
      statusPurpose: "revocation",
      statusListIndex: 0,
      statusListCredential: URL_,
    },
  };

  const operational: OperationalCredential = await delegation.issueOperationalCredential({
    grantorIdentityCredential,
    requestorDid: "did:web:ga.example:agents:requestor",
    requestorClientId: "requestor",
    scope: { action: "demo" },
  });

  const key = statusCacheKey(
    operational.credentialStatus.statusListCredential,
    operational.credentialStatus.statusListIndex,
  );
  await statusCache.put(key, { fetchTime: new Date(), isRevoked: false }, 60);
  assert.notEqual(await statusCache.get(key), null);

  await delegation.revoke(operational);

  assert.equal(await statusCache.get(key), null);
  console.log("OK: T15 DelegationManager.revoke() evicts the shared status cache");
}

// T16 — real Redis round-trip (skipped if no TEST_REDIS_URL)
{
  const url = process.env.TEST_REDIS_URL;
  if (!url) {
    console.log("SKIP: T16 real Redis round-trip (TEST_REDIS_URL not set)");
  } else {
    const { RedisStatusCache } = await import("../src/status-cache.js");
    const cache = new RedisStatusCache({ url, namespace: "test:stls:identity:statuscache" });
    const now = new Date();
    await cache.put("k", { fetchTime: now, isRevoked: false }, 60);
    assert.deepEqual(await cache.get("k"), { fetchTime: now, isRevoked: false });
    await cache.evict("k");
    assert.equal(await cache.get("k"), null);
    await cache.close();
    console.log("OK: T16 RedisStatusCache round trip");
  }
}

resetEnv();

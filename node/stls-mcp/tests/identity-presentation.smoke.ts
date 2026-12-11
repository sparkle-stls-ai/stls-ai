/**
 * identity-presentation.smoke.ts
 * ---------------------------------
 * Node mirror of python/stls-mcp/tests/test_stls_mcp_identity_presentation.py.
 * Covers issue #46: the DID/VC identity-presentation hook (issue #15
 * gap #1) brought to stls-mcp's wrapWithAuth()/createSecureMcpApp()
 * (`identityVerifier`) and createStlsFetch() (`identityChallengeHandler`).
 *
 * Calls encryptedHandler()'s returned function (wrapped with
 * wrapWithAuth()) DIRECTLY — same "real server-side code, not a
 * hand-crafted mock" architecture as transport-retry.smoke.ts — so
 * these tests prove the client and server sides actually agree on the
 * wire format, not just that each half does what this file assumes
 * the other half does.
 *
 * This suite does NOT exercise real stls-identity crypto (Sentinel,
 * VerifiablePresentation) — identityVerifier/identityChallengeHandler
 * are minimal fake duck-typed objects here, proving the hook's wiring
 * and off-by-default guarantee independent of any identity backend.
 *
 * Coverage (same structure as the Python suite):
 *   1. off-by-default — no identityVerifier -> never
 *      ERR_IDENTITY_CHALLENGE_REQUIRED
 *   2. challenge required -> 401 + ERR_IDENTITY_CHALLENGE_REQUIRED + a
 *      challenge
 *   3. accepted presentation passes the check, request reaches the
 *      inner handler
 *   4. rejected presentation is denied with a distinct error code
 *   5. identityVerifier configured ALONE (no apiKeyManager/auth) still
 *      engages the gate — regression for the same early-return fix
 *      python/stls-mcp needed
 *   6. apiKeyManager success still falls through to the identity check
 *      cleanly when identityVerifier is undefined
 *   7. createStlsFetch()'s client-side retry-once on an identity
 *      challenge
 *   8. identityChallengeHandler=undefined (default): unchanged
 *      behavior, the 401 just propagates
 *   9. regression: identity retry survives a session-expiry
 *      re-handshake — the brand-new session must get its own identity
 *      retry, not have it denied by a flag carried over from the old
 *      session (same bug/fix as stls-a2a's STLSHttpxTransport, 0.1.20)
 *   10. looksLikeIdentityChallengeRequired distinguishes the identity
 *      error from a session-expiry 401
 *   11. regression (issue #103): two concurrent requests sharing the
 *      same still-cached challenge cannot both pass verification
 */

import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { InMemorySessionCache, StlsTransport } from "stls-core";
import { encryptedHandler } from "../src/middleware.js";
import { wrapWithAuth, type IdentityVerifierLike } from "../src/auth.js";
import { createStlsFetch, looksLikeIdentityChallengeRequired } from "../src/transport.js";
import { ERR_IDENTITY_CHALLENGE_REQUIRED, ERR_SESSION_EXPIRED, MCP_PLAIN_PATH } from "../src/constants.js";

function freshKey(): Buffer {
  return randomBytes(32);
}

const SID1 = "session-identity-aaaa";
const KID1 = "kid-identity-aaa";
const STLS_URL = "http://testserver/mcp-stls";

class FakeIdentityVerifier implements IdentityVerifierLike {
  calls: string[] = [];
  constructor(private readonly ok: boolean) {}
  async verifyRequest(_request: Request, options: { challenge: string }) {
    this.calls.push(options.challenge);
    return this.ok ? { ok: true } : { ok: false, error: "fake rejection" };
  }
}

/** Like FakeIdentityVerifier, but verifyRequest() awaits before
 * returning — widens the window a real signature check would occupy,
 * to actually exercise the race window issue #103 closes. */
class SlowIdentityVerifier implements IdentityVerifierLike {
  calls: string[] = [];
  constructor(private readonly delayMs: number) {}
  async verifyRequest(_request: Request, options: { challenge: string }) {
    this.calls.push(options.challenge);
    await new Promise((resolve) => setTimeout(resolve, this.delayMs));
    return { ok: true };
  }
}

const fakeApiKeyManager = {
  async validateRequest() {
    return { ok: true, result: "ok" };
  },
} as never;

async function echoInnerHandle(request: Request): Promise<Response> {
  const url = new URL(request.url);
  assert.equal(url.pathname, MCP_PLAIN_PATH);
  const payload = (await request.json()) as { id?: unknown };
  return new Response(
    JSON.stringify({ jsonrpc: "2.0", result: payload, id: payload.id }),
    { status: 200, headers: { "content-type": "application/json" } },
  );
}

async function errorInfo(response: Response): Promise<{ code: unknown; message: string }> {
  const body = (await response.json()) as { error?: { code?: unknown; message?: string; challenge?: string } };
  return { code: body.error?.code, message: body.error?.message ?? "" };
}

async function main(): Promise<void> {
  // 1 — off by default
  {
    const cache = new InMemorySessionCache({ maxSize: 10, ttlSeconds: 60 });
    const handler = wrapWithAuth(encryptedHandler(echoInnerHandle, cache), { identityVerifier: undefined });

    const response = await handler(
      new Request(STLS_URL, {
        method: "POST",
        headers: { "X-STLS-Session-ID": "unknown-session" },
        body: JSON.stringify({ jsonrpc: "2.0", method: "ping", id: 1 }),
      }),
    );
    const { code } = await errorInfo(response);
    assert.notEqual(code, ERR_IDENTITY_CHALLENGE_REQUIRED);
    console.log("OK: 1 off-by-default, identity check never fires");
  }

  // 2 — challenge required
  {
    const cache = new InMemorySessionCache({ maxSize: 10, ttlSeconds: 60 });
    const key1 = freshKey();
    await cache.put(SID1, KID1, key1);
    const verifier = new FakeIdentityVerifier(true);
    const handler = wrapWithAuth(encryptedHandler(echoInnerHandle, cache), { identityVerifier: verifier });

    const response = await handler(
      new Request(STLS_URL, {
        method: "POST",
        headers: { "X-STLS-Session-ID": SID1 },
        body: JSON.stringify({ jsonrpc: "2.0", method: "ping", id: 1 }),
      }),
    );
    assert.equal(response.status, 401);
    const { code } = await errorInfo(response);
    assert.equal(code, ERR_IDENTITY_CHALLENGE_REQUIRED);
    assert.deepEqual(verifier.calls, []); // challenge issuance doesn't need the verifier at all
    console.log("OK: 2 challenge issued, verifier not called yet");
  }

  // 3 — accepted presentation passes the identity check
  {
    const cache = new InMemorySessionCache({ maxSize: 10, ttlSeconds: 60 });
    const key1 = freshKey();
    await cache.put(SID1, KID1, key1);
    const verifier = new FakeIdentityVerifier(true);
    const handler = wrapWithAuth(encryptedHandler(echoInnerHandle, cache), { identityVerifier: verifier });

    const resp1 = await handler(
      new Request(STLS_URL, {
        method: "POST",
        headers: { "X-STLS-Session-ID": SID1 },
        body: JSON.stringify({ jsonrpc: "2.0", method: "ping", id: 1 }),
      }),
    );
    const body1 = (await resp1.json()) as { error: { challenge: string } };
    const challenge = body1.error.challenge;
    assert.ok(challenge);

    const transport = new StlsTransport(key1, SID1);
    const envelope = transport.encryptJson({ jsonrpc: "2.0", method: "ping", id: 1 });
    const resp2 = await handler(
      new Request(STLS_URL, {
        method: "POST",
        headers: { "X-STLS-Session-ID": SID1, "X-STLS-Identity-Presentation": "ZmFrZS12cA==" },
        body: JSON.stringify(envelope),
      }),
    );
    assert.equal(resp2.status, 200);
    assert.deepEqual(verifier.calls, [challenge]);
    console.log("OK: 3 accepted presentation passes the identity check");
  }

  // 4 — rejected presentation is denied
  {
    const cache = new InMemorySessionCache({ maxSize: 10, ttlSeconds: 60 });
    const key1 = freshKey();
    await cache.put(SID1, KID1, key1);
    const verifier = new FakeIdentityVerifier(false);
    const handler = wrapWithAuth(encryptedHandler(echoInnerHandle, cache), { identityVerifier: verifier });

    const resp1 = await handler(
      new Request(STLS_URL, {
        method: "POST",
        headers: { "X-STLS-Session-ID": SID1 },
        body: JSON.stringify({ jsonrpc: "2.0", method: "ping", id: 1 }),
      }),
    );
    assert.ok(((await resp1.json()) as { error: { challenge: string } }).error.challenge);

    const resp2 = await handler(
      new Request(STLS_URL, {
        method: "POST",
        headers: { "X-STLS-Session-ID": SID1, "X-STLS-Identity-Presentation": "dGFtcGVyZWQ=" },
        body: JSON.stringify({ jsonrpc: "2.0", method: "ping", id: 1 }),
      }),
    );
    const { code, message } = await errorInfo(resp2);
    assert.equal(resp2.status, 401);
    assert.notEqual(code, ERR_IDENTITY_CHALLENGE_REQUIRED);
    assert.match(message, /identity/);
    console.log("OK: 4 rejected presentation denied with a distinct error code");
  }

  // 5 — identityVerifier alone engages the gate (the early-return fix)
  {
    const cache = new InMemorySessionCache({ maxSize: 10, ttlSeconds: 60 });
    const key1 = freshKey();
    await cache.put(SID1, KID1, key1);
    const verifier = new FakeIdentityVerifier(true);
    const handler = wrapWithAuth(encryptedHandler(echoInnerHandle, cache), {
      auth: undefined,
      apiKeyManager: undefined,
      identityVerifier: verifier,
    });

    const response = await handler(
      new Request(STLS_URL, {
        method: "POST",
        headers: { "X-STLS-Session-ID": SID1 },
        body: JSON.stringify({ jsonrpc: "2.0", method: "ping", id: 1 }),
      }),
    );
    assert.equal(response.status, 401);
    const { code } = await errorInfo(response);
    assert.equal(code, ERR_IDENTITY_CHALLENGE_REQUIRED);
    console.log("OK: 5 identityVerifier alone engages the auth gate");
  }

  // 6 — apiKeyManager success still falls through cleanly
  {
    const cache = new InMemorySessionCache({ maxSize: 10, ttlSeconds: 60 });
    const handler = wrapWithAuth(encryptedHandler(echoInnerHandle, cache), {
      apiKeyManager: fakeApiKeyManager,
      identityVerifier: undefined,
    });

    const response = await handler(
      new Request(STLS_URL, {
        method: "POST",
        headers: { "X-STLS-Session-ID": "sess-km" },
        body: JSON.stringify({ jsonrpc: "2.0", method: "ping", id: 1 }),
      }),
    );
    const { code } = await errorInfo(response);
    assert.notEqual(code, ERR_IDENTITY_CHALLENGE_REQUIRED);
    console.log("OK: 6 apiKeyManager success falls through to the identity check cleanly");
  }

  // 7 — client-side retry-once on an identity challenge
  {
    const cache = new InMemorySessionCache({ maxSize: 10, ttlSeconds: 60 });
    const key1 = freshKey();
    await cache.put(SID1, KID1, key1);
    const verifier = new FakeIdentityVerifier(true);
    const handler = wrapWithAuth(encryptedHandler(echoInnerHandle, cache), { identityVerifier: verifier });
    const transport = new StlsTransport(key1, SID1);

    const seenChallenges: string[] = [];
    const stlsFetch = createStlsFetch(SID1, transport, {
      fetch: (url, init) => handler(new Request(url, init)),
      identityChallengeHandler: (challenge) => {
        seenChallenges.push(challenge);
        return { "X-STLS-Identity-Presentation": "ZmFrZS12cA==" };
      },
    });

    const response = await stlsFetch(STLS_URL, {
      method: "POST",
      body: JSON.stringify({ jsonrpc: "2.0", method: "ping", id: 1 }),
    });
    assert.equal(response.status, 200);
    assert.equal(seenChallenges.length, 1);
    assert.deepEqual(verifier.calls, seenChallenges);
    const decoded = (await response.json()) as { result: { method: string } };
    assert.equal(decoded.result.method, "ping");
    console.log("OK: 7 client retries once on an identity challenge and succeeds");
  }

  // 8 — no handler configured: unchanged behavior
  {
    const cache = new InMemorySessionCache({ maxSize: 10, ttlSeconds: 60 });
    const key1 = freshKey();
    await cache.put(SID1, KID1, key1);
    const verifier = new FakeIdentityVerifier(true);
    const handler = wrapWithAuth(encryptedHandler(echoInnerHandle, cache), { identityVerifier: verifier });
    const transport = new StlsTransport(key1, SID1);

    const stlsFetch = createStlsFetch(SID1, transport, {
      fetch: (url, init) => handler(new Request(url, init)),
    });

    const response = await stlsFetch(STLS_URL, {
      method: "POST",
      body: JSON.stringify({ jsonrpc: "2.0", method: "ping", id: 1 }),
    });
    assert.equal(response.status, 401);
    assert.deepEqual(verifier.calls, []);
    console.log("OK: 8 identityChallengeHandler undefined, behaves like before");
  }

  // 9 — regression: identity retry must not be "used up" permanently by
  // an OLD session — a session-expiry retry hands the request a
  // brand-new sessionId that has never presented an identity, so it
  // must get its own identity-challenge retry even if the old session
  // already used one. Same bug, same fix, as stls-a2a's
  // STLSHttpxTransport (see that package's CHANGELOG, 0.1.20) and the
  // Python side of this file (test_stls_mcp_identity_presentation.py).
  // wrapWithAuth's identity-challenge cache is keyed by sessionId, so a
  // brand-new SID2 (from the rehandshake) has no cached challenge of
  // its own — the gate issues a FRESH challenge for SID2 and denies the
  // stale SID1-signed header outright, never even calling
  // verifyRequest(). Only a client that retries AGAIN picks up that
  // fresh challenge and succeeds.
  {
    const cache = new InMemorySessionCache({ maxSize: 10, ttlSeconds: 60 });
    // SID1 deliberately NOT put into the cache: simulates an
    // already-expired session the client doesn't know about yet.
    const oldTransport = new StlsTransport(freshKey(), SID1);
    const verifier = new FakeIdentityVerifier(true);
    const handler = wrapWithAuth(encryptedHandler(echoInnerHandle, cache), { identityVerifier: verifier });

    const SID2 = "session-identity-bbbb";
    const KID2 = "kid-identity-bbb";

    let rehandshakeCalls = 0;
    const seenChallenges: string[] = [];
    const stlsFetch = createStlsFetch(SID1, oldTransport, {
      fetch: (url, init) => handler(new Request(url, init)),
      rehandshake: async () => {
        rehandshakeCalls++;
        const key2 = freshKey();
        const newTransport = new StlsTransport(key2, SID2);
        await cache.put(SID2, KID2, key2); // what a real handshake does server-side
        return { sessionId: SID2, transport: newTransport };
      },
      identityChallengeHandler: (challenge) => {
        seenChallenges.push(challenge);
        return { "X-STLS-Identity-Presentation": "ZmFrZS12cA==" };
      },
    });

    const response = await stlsFetch(STLS_URL, {
      method: "POST",
      body: JSON.stringify({ jsonrpc: "2.0", method: "ping", id: 1 }),
    });

    assert.equal(response.status, 200);
    // Once for the old (stale) session, once more for the brand-new one
    // born from the session-expiry re-handshake — NOT collapsed into one.
    assert.equal(seenChallenges.length, 2);
    assert.equal(rehandshakeCalls, 1);
    const decoded = (await response.json()) as { result: { method: string } };
    assert.equal(decoded.result.method, "ping");
    console.log("OK: 9 identity retry survives a session-expiry re-handshake");
  }

  // 10 — looksLikeIdentityChallengeRequired distinguishes session expiry
  {
    const challengeRequired = new Response(
      JSON.stringify({
        jsonrpc: "2.0",
        error: { code: ERR_IDENTITY_CHALLENGE_REQUIRED, message: "x", challenge: "chal-1" },
        id: null,
      }),
      { status: 401 },
    );
    assert.equal(await looksLikeIdentityChallengeRequired(challengeRequired), "chal-1");

    const sessionExpired = new Response(
      JSON.stringify({ jsonrpc: "2.0", error: { code: ERR_SESSION_EXPIRED, message: "x" }, id: null }),
      { status: 401 },
    );
    assert.equal(await looksLikeIdentityChallengeRequired(sessionExpired), undefined);

    const notJson = new Response("plain text, not json", { status: 401 });
    assert.equal(await looksLikeIdentityChallengeRequired(notJson), undefined);

    console.log("OK: 10 looksLikeIdentityChallengeRequired distinguishes session expiry");
  }

  // 11 — regression for issue #103's TOCTOU race: two concurrent
  // requests carrying the same signed presentation for the SAME
  // still-cached challenge must not both succeed. Before the fix (pop
  // only after a successful, potentially slow verifyRequest()), both
  // calls would read the same cached challenge before either removed
  // it. With the atomic pop-before-verify fix, only the first to run
  // pop() can ever see the entry — the second gets undefined and is
  // denied with a freshly minted challenge instead, never even
  // reaching verifyRequest().
  {
    const cache = new InMemorySessionCache({ maxSize: 10, ttlSeconds: 60 });
    const key1 = freshKey();
    await cache.put(SID1, KID1, key1);
    const verifier = new SlowIdentityVerifier(50);
    const handler = wrapWithAuth(encryptedHandler(echoInnerHandle, cache), { identityVerifier: verifier });

    const resp0 = await handler(
      new Request(STLS_URL, {
        method: "POST",
        headers: { "X-STLS-Session-ID": SID1 },
        body: JSON.stringify({ jsonrpc: "2.0", method: "ping", id: 1 }),
      }),
    );
    const body0 = (await resp0.json()) as { error: { challenge: string } };
    const challenge = body0.error.challenge;

    const transport = new StlsTransport(key1, SID1);
    const envelope = transport.encryptJson({ jsonrpc: "2.0", method: "ping", id: 1 });
    const attempt = () =>
      handler(
        new Request(STLS_URL, {
          method: "POST",
          headers: { "X-STLS-Session-ID": SID1, "X-STLS-Identity-Presentation": "ZmFrZS12cA==" },
          body: JSON.stringify(envelope),
        }),
      );

    const [resp1, resp2] = await Promise.all([attempt(), attempt()]);
    const statuses = [resp1.status, resp2.status].sort();
    assert.deepEqual(statuses, [200, 401]);
    assert.deepEqual(verifier.calls, [challenge]);
    console.log("OK: 11 concurrent requests cannot both consume the same challenge");
  }

  console.log("\nAll identity-presentation.smoke.ts checks passed.");
}

main().catch((err) => {
  console.error("FAILED:", err);
  process.exit(1);
});

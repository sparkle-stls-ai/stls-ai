/**
 * http-retry.smoke.ts
 * ---------------------
 * Node mirror of python/stls-core/tests/http_retry_test.py: the shared
 * retry policy (http-retry.ts) introduced to fix a real production
 * symptom — a client-side STLS handshake (client-handshake.ts) failing
 * outright with a 503 when the target was a Cloud Run instance still
 * scaling up from zero, with no second attempt anywhere on that path.
 * No real network: a fake `fetch`-shaped function simulates connection
 * errors and status codes.
 *
 * Coverage:
 *   R01 — succeeds on the first try, no retry triggered.
 *   R02 — retries a thrown connection error, then succeeds.
 *   R03 — retries a 503, then succeeds.
 *   R04 — does NOT retry a 404 — returns it immediately.
 *   R05 — attempts exhausted on a persistent 503 → returns the last
 *         (failed) response, doesn't throw (caller decides).
 *   R06 — attempts exhausted on a persistent connection error → throws
 *         the original error.
 *   R07 — attempts=0 disables retrying entirely.
 *   R08 — performClientHandshake (client-handshake.ts) retries a
 *         persistent 503 the configured number of times before
 *         surfacing StlsHandshakeFailed — confirms the wiring, not
 *         just the policy in isolation.
 */

import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { requestWithRetry } from "../src/http-retry.js";
import { performClientHandshake, StlsHandshakeFailed } from "../src/client-handshake.js";

function textResponse(status: number, body = ""): Response {
  return new Response(body, { status });
}

// R01 — succeeds first try
{
  let calls = 0;
  const resp = await requestWithRetry(
    async () => {
      calls += 1;
      return textResponse(200, "ok");
    },
    { attempts: 2, backoffSeconds: 0 },
  );
  assert.equal(resp.status, 200);
  assert.equal(calls, 1);
  console.log("OK: R01 succeeds on the first try, no retry");
}

// R02 — recovers from a thrown connection error
{
  let calls = 0;
  const resp = await requestWithRetry(
    async () => {
      calls += 1;
      if (calls < 3) throw new Error("connection refused");
      return textResponse(200, "ok");
    },
    { attempts: 2, backoffSeconds: 0 },
  );
  assert.equal(resp.status, 200);
  assert.equal(calls, 3);
  console.log("OK: R02 recovers from a connection error after retrying");
}

// R03 — recovers from a 503
{
  let calls = 0;
  const resp = await requestWithRetry(
    async () => {
      calls += 1;
      return calls < 2 ? textResponse(503, "cold start") : textResponse(200, "ok");
    },
    { attempts: 2, backoffSeconds: 0 },
  );
  assert.equal(resp.status, 200);
  assert.equal(calls, 2);
  console.log("OK: R03 recovers from a 503 after retrying");
}

// R04 — does not retry a 404
{
  let calls = 0;
  const resp = await requestWithRetry(
    async () => {
      calls += 1;
      return textResponse(404, "not found");
    },
    { attempts: 2, backoffSeconds: 0 },
  );
  assert.equal(resp.status, 404);
  assert.equal(calls, 1);
  console.log("OK: R04 does not retry a 404");
}

// R05 — exhausts attempts on persistent 503, returns the last response
{
  let calls = 0;
  const resp = await requestWithRetry(
    async () => {
      calls += 1;
      return textResponse(503, "still cold");
    },
    { attempts: 2, backoffSeconds: 0 },
  );
  assert.equal(resp.status, 503);
  assert.equal(calls, 3); // first attempt + 2 retries
  console.log("OK: R05 exhausts attempts on a persistent 503, returns it instead of throwing");
}

// R06 — exhausts attempts on a persistent connection error, rethrows
{
  let calls = 0;
  await assert.rejects(
    requestWithRetry(
      async () => {
        calls += 1;
        throw new Error("connection refused");
      },
      { attempts: 1, backoffSeconds: 0 },
    ),
    /connection refused/,
  );
  assert.equal(calls, 2); // first attempt + 1 retry
  console.log("OK: R06 exhausts attempts on a persistent connection error, rethrows");
}

// R07 — attempts=0 disables retry
{
  let calls = 0;
  const resp = await requestWithRetry(
    async () => {
      calls += 1;
      return textResponse(503, "cold");
    },
    { attempts: 0, backoffSeconds: 0 },
  );
  assert.equal(resp.status, 503);
  assert.equal(calls, 1);
  console.log("OK: R07 attempts=0 disables retry");
}

// R08 — performClientHandshake retries a persistent 503 before giving up
{
  let calls = 0;
  const fakeFetch = async (): Promise<Response> => {
    calls += 1;
    return textResponse(503, "cold start");
  };
  await assert.rejects(
    performClientHandshake("http://agent.test", randomBytes(32), {
      clientId: "test-client",
      fetch: fakeFetch,
    }),
    StlsHandshakeFailed,
  );
  // Default HTTP_RETRY_ATTEMPTS is 2 (no env override in this smoke run) → 3 calls.
  assert.equal(calls, 3);
  console.log("OK: R08 performClientHandshake retries a persistent 503 (3 calls) before failing");
}

console.log("All http-retry.smoke.ts checks passed.");

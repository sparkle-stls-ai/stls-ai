/**
 * anti-replay.smoke.ts
 * -----------------------
 * Node mirror of python/stls-mcp/tests/test_stls_mcp_anti_replay.py.
 * Confirms encryptedHandler() actually wires in AntiReplayWindow
 * (issue #100): an encrypted envelope captured off the wire and resent
 * verbatim (same IV) is rejected on the second delivery, while two
 * DIFFERENT encryptions of the same logical message (fresh IV each
 * time, exactly what a real client naturally produces) both succeed.
 *
 * Coverage:
 *   A01 — antiReplay undefined (default): the exact same envelope can
 *         be "replayed" without being rejected — confirms the check is
 *         truly opt-in, zero behavior change when unset
 *   A02 — antiReplay configured: resending the EXACT same envelope
 *         bytes is rejected on the second delivery
 *   A03 — antiReplay configured: two FRESH encryptions of the same
 *         logical payload (different IV each) both succeed — the
 *         check is per-IV, not per-payload-content
 *   A04 — a replay on one sessionId does not affect an unrelated session
 */

import assert from "node:assert/strict";
import { InMemorySessionCache, StlsTransport, InMemoryAntiReplayWindow, type StlsEnvelopeDict } from "stls-core";
import { encryptedHandler } from "../src/middleware.js";

const KEY1 = Buffer.alloc(32, 1);
const SID1 = "session-aaaa";
const SID2 = "session-bbbb";
const KID1 = "kid-aaa";

async function echoPlainApp(request: Request): Promise<Response> {
  const payload = (await request.json()) as { id?: unknown };
  return new Response(JSON.stringify({ jsonrpc: "2.0", result: payload, id: payload.id }), {
    status: 200,
    headers: { "content-type": "application/json" },
  });
}

function postEnvelope(
  handler: (request: Request) => Promise<Response>,
  sessionId: string,
  envelope: StlsEnvelopeDict,
): Promise<Response> {
  return handler(
    new Request("http://testserver/mcp-stls", {
      method: "POST",
      headers: { "content-type": "application/json", "X-STLS-Session-ID": sessionId },
      body: JSON.stringify(envelope),
    }),
  );
}

// A01
{
  const cache = new InMemorySessionCache();
  await cache.put(SID1, KID1, KEY1);
  const transport = new StlsTransport(KEY1, SID1);
  const handler = encryptedHandler(echoPlainApp, cache);

  const envelope = transport.encryptJson({ jsonrpc: "2.0", method: "ping", id: 1 });
  const r1 = await postEnvelope(handler, SID1, envelope);
  const r2 = await postEnvelope(handler, SID1, envelope);
  assert.equal(r1.status, 200);
  assert.equal(r2.status, 200); // anti-replay disabled — no rejection
  console.log("OK: A01 antiReplay undefined -> resend allowed (zero behavior change)");
}

// A02
{
  const cache = new InMemorySessionCache();
  await cache.put(SID1, KID1, KEY1);
  const transport = new StlsTransport(KEY1, SID1);
  const handler = encryptedHandler(echoPlainApp, cache, { antiReplay: new InMemoryAntiReplayWindow() });

  const envelope = transport.encryptJson({ jsonrpc: "2.0", method: "ping", id: 1 });
  const r1 = await postEnvelope(handler, SID1, envelope);
  const r2 = await postEnvelope(handler, SID1, envelope);
  assert.equal(r1.status, 200);
  assert.equal(r2.status, 400);
  const body = (await r2.json()) as { error: { message: string } };
  assert.ok(body.error.message.includes("Replay detected"));
  console.log("OK: A02 exact replay rejected on the second delivery");
}

// A03
{
  const cache = new InMemorySessionCache();
  await cache.put(SID1, KID1, KEY1);
  const transport = new StlsTransport(KEY1, SID1);
  const handler = encryptedHandler(echoPlainApp, cache, { antiReplay: new InMemoryAntiReplayWindow() });

  const envelope1 = transport.encryptJson({ jsonrpc: "2.0", method: "ping", id: 1 });
  const envelope2 = transport.encryptJson({ jsonrpc: "2.0", method: "ping", id: 1 }); // same payload, fresh IV
  assert.notEqual(envelope1.iv, envelope2.iv);
  const r1 = await postEnvelope(handler, SID1, envelope1);
  const r2 = await postEnvelope(handler, SID1, envelope2);
  assert.equal(r1.status, 200);
  assert.equal(r2.status, 200);
  console.log("OK: A03 two fresh encryptions of the same payload both succeed");
}

// A04
{
  const cache = new InMemorySessionCache();
  await cache.put(SID1, KID1, KEY1);
  await cache.put(SID2, "kid-bbb", KEY1);
  const transport1 = new StlsTransport(KEY1, SID1);
  const transport2 = new StlsTransport(KEY1, SID2);
  const handler = encryptedHandler(echoPlainApp, cache, { antiReplay: new InMemoryAntiReplayWindow() });

  const envelope1 = transport1.encryptJson({ jsonrpc: "2.0", method: "ping", id: 1 });
  const r1 = await postEnvelope(handler, SID1, envelope1);
  const r1Replay = await postEnvelope(handler, SID1, envelope1);
  assert.equal(r1.status, 200);
  assert.equal(r1Replay.status, 400);

  const envelope2 = transport2.encryptJson({ jsonrpc: "2.0", method: "ping", id: 1 });
  const r2 = await postEnvelope(handler, SID2, envelope2);
  assert.equal(r2.status, 200); // unrelated session, unaffected by SID1's replay
  console.log("OK: A04 a replay on one session does not affect an unrelated session");
}

console.log("All anti-replay.smoke.ts checks passed.");

/**
 * client_mcp.ts — 21_client_protocol_hardening (Node)
 * -------------------------------------------------------
 * Node MCP client — CROSS-LANGUAGE: targets the PYTHON MCP server
 * (../../server/21_server_protocol_hardening/server_mcp.py, default
 * port 8022), proving issues #99/#106/#100 behave identically when
 * client and server are written in different languages. The reverse
 * direction (Python client -> Node server) is client_mcp.py against
 * server_mcp.ts (port 8023) — see that file.
 *
 * Same three scenarios as client.py/client.ts (A2A), run against MCP
 * instead:
 *   1. Correct trusted key (issue #99) -> handshake succeeds, a real
 *      tool call round-trips through the official MCP SDK client.
 *   2. The exact same encrypted envelope sent twice (issue #100) ->
 *      second delivery rejected. Built and sent manually (bypassing
 *      the SDK's own request plumbing) so the exact same ciphertext
 *      bytes can be replayed — this server's stateless mode accepts a
 *      bare tools/call with no preceding initialize, so no handshake
 *      dance is needed to craft it.
 *   3. Wrong trusted key -> handshake rejected outright.
 *
 * Run (after `python bootstrap_keys.py` in the server directory, and
 * after starting server_mcp.py there):
 *   npm install
 *   npx tsx client_mcp.ts
 */
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

import { HEADER_SESSION_ID, ed25519GenerateKeypair, performPqcClientHandshake } from "stls-core";
import { createStlsFetch } from "stls-mcp";

const HERE = dirname(fileURLToPath(import.meta.url));
const BASE_URL = process.env.SERVER_URL ?? "http://localhost:8022";

function setClientTrustedKeys(keys: Record<string, string>): void {
  delete process.env.STLS_HANDSHAKE_IDENTITY_TRUSTED_KEY_ED25519;
  delete process.env.STLS_HANDSHAKE_IDENTITY_TRUSTED_KEY_MLDSA;
  for (const [envName, value] of Object.entries(keys)) {
    process.env[envName] = value;
  }
}

function loadClientKeys(): Record<string, string> {
  return JSON.parse(readFileSync(join(HERE, "client_keys.json"), "utf-8"));
}

async function scenario1CorrectKeySucceeds(): Promise<void> {
  console.log("\n--- Scenario 1 (MCP, Node->Python): correct trusted key configured (issue #99) ---");
  setClientTrustedKeys(loadClientKeys());

  const { sessionId, transport } = await performPqcClientHandshake(BASE_URL, { clientId: "demo-client-node" });
  console.log(`Handshake succeeded, session_id=${sessionId}`);
  console.log("Server's long-term identity signature verified against the pinned key — OK.");

  const stlsFetch = createStlsFetch(sessionId, transport);
  const mcpClient = new Client({ name: "demo-client-node", version: "1.0.0" });
  const clientTransport = new StreamableHTTPClientTransport(new URL(`${BASE_URL}/mcp-stls`), { fetch: stlsFetch });
  await mcpClient.connect(clientTransport);

  const result = await mcpClient.callTool({ name: "echo", arguments: { message: "hello" } });
  const text = (result.content as Array<{ text?: string }>)[0]?.text;
  console.log(`Server replied: ${text}`);
  await mcpClient.close();
}

async function scenario2ReplayRejected(): Promise<void> {
  console.log("\n--- Scenario 2 (MCP, Node->Python): exact replay of a captured envelope (issue #100) ---");
  setClientTrustedKeys(loadClientKeys());

  const { sessionId, transport } = await performPqcClientHandshake(BASE_URL, { clientId: "demo-client-node" });

  const body = { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "echo", arguments: { message: "replay me" } } };
  const envelope = transport.encryptJson(body);

  const headers = { "content-type": "application/json", accept: "application/json, text/event-stream", [HEADER_SESSION_ID]: sessionId };

  const resp1 = await fetch(`${BASE_URL}/mcp-stls`, { method: "POST", headers, body: JSON.stringify(envelope) });
  console.log(`First delivery: HTTP ${resp1.status} — accepted`);
  await resp1.text();

  // The SAME envelope bytes, sent again.
  const resp2 = await fetch(`${BASE_URL}/mcp-stls`, { method: "POST", headers, body: JSON.stringify(envelope) });
  const resp2Body = await resp2.text();
  console.log(`Second delivery (exact replay): HTTP ${resp2.status} — ${resp2Body}`);
  if (resp2.status < 400) {
    throw new Error("expected the replay to be rejected");
  }
}

async function scenario3WrongKeyRejected(): Promise<void> {
  console.log("\n--- Scenario 3 (MCP, Node->Python): WRONG trusted key configured (simulated MITM/misconfiguration) ---");
  const { publicKey: bogusPub } = ed25519GenerateKeypair(); // NOT the server's real public key
  setClientTrustedKeys({ STLS_HANDSHAKE_IDENTITY_TRUSTED_KEY_ED25519: bogusPub.toString("base64") });

  try {
    await performPqcClientHandshake(BASE_URL, { clientId: "demo-client-node" });
    console.log("UNEXPECTED: handshake succeeded with the wrong trusted key!");
  } catch (exc) {
    console.log(`Handshake correctly REJECTED: ${(exc as Error).message}`);
  }
}

async function main(): Promise<void> {
  await scenario1CorrectKeySucceeds();
  await scenario2ReplayRejected();
  await scenario3WrongKeyRejected();
  process.exit(0);
}

void main();

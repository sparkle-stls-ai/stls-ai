/**
 * server_mcp.ts — 21_server_protocol_hardening (Node)
 * ------------------------------------------------------
 * Same hardening (issues #99/#106/#100) as server_mcp.py, but written
 * in Node — used for the CROSS-LANGUAGE demonstration: this server is
 * meant to be driven by the PYTHON client
 * (../../client/21_client_protocol_hardening/client_mcp.py), proving
 * the handshake identity signature, version negotiation and
 * anti-replay window all behave identically regardless of which
 * language wrote which side. See server_mcp.py (this same directory)
 * for the Python server, driven by this sample's Node client
 * (client_mcp.ts) — the two directions together are the
 * cross-language proof.
 *
 * Reads server_keys.json, written by bootstrap_keys.py (run once —
 * it also covers server.py and server_mcp.py).
 *
 * Run:
 *   npm install
 *   npx tsx server_mcp.ts
 */
import { createServer } from "node:http";
import { readFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

import { AntiReplayWindowFactory, KeySessionProviderFactory, KeySessionProviderType } from "stls-core";
import { createSecureMcpApp, toNodeRequestListener } from "stls-mcp";

const HERE = dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.MCP_PORT ?? "8023");
const IDENTITY_ENABLED = (process.env.IDENTITY_ENABLED ?? "true").trim().toLowerCase() !== "false";

process.env.KEY_PROVIDER_NAME ??= "pqc";

function loadServerIdentityKeys(): void {
  if (!IDENTITY_ENABLED) {
    console.log("IDENTITY_ENABLED=false — handshake responses will NOT be signed (issue #99 disabled).");
    return;
  }
  const keysFile = join(HERE, "server_keys.json");
  if (!existsSync(keysFile)) {
    throw new Error(`${keysFile} not found — run \`python bootstrap_keys.py\` first.`);
  }
  const keys: Record<string, string> = JSON.parse(readFileSync(keysFile, "utf-8"));
  for (const [envName, value] of Object.entries(keys)) {
    process.env[envName] = value;
  }
  console.log("Handshake identity signing ENABLED (issue #99): hybrid Ed25519 + ML-DSA-65.");
}

function getServer(): McpServer {
  const server = new McpServer({ name: "protocol-hardening-mcp-node", version: "1.0.0" });

  server.registerTool(
    "echo",
    { description: "Returns the message prefixed with the language of the server that answered.", inputSchema: { message: z.string() } },
    async ({ message }) => ({ content: [{ type: "text", text: `echo from node: ${JSON.stringify(message)}` }] }),
  );

  return server;
}

async function main(): Promise<void> {
  loadServerIdentityKeys();

  const provider = await KeySessionProviderFactory.getSessionProvider({
    sessionType: KeySessionProviderType.SERVER,
    name: "pqc",
    port: PORT,
  });

  const app = await createSecureMcpApp(getServer, provider, {
    // issue #100 — in-memory by default; STLS_ANTI_REPLAY_BACKEND=redis
    // for a window shared across replicas.
    antiReplay: await AntiReplayWindowFactory.build(),
  });
  const httpServer = createServer(toNodeRequestListener(app));
  httpServer.listen(PORT, "0.0.0.0", () => {
    console.log("=".repeat(70));
    console.log(`Protocol Hardening MCP sample, Node server — port ${PORT}`);
    console.log(`handshake identity (issue #99): ${IDENTITY_ENABLED ? "ENABLED" : "disabled"}`);
    console.log("anti-replay window (issue #100): ENABLED (unconditional in this sample)");
    console.log("=".repeat(70));
    console.log(`Plain:  http://localhost:${PORT}/mcp`);
    console.log(`Secure: http://localhost:${PORT}/mcp-stls`);
  });
}

void main();

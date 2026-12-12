/**
 * stls-core (Node.js)
 * -------------------
 * TypeScript port of python/stls-core. See README.md for the porting
 * status and what remains on the Python side (arqit_py via the sidecar).
 */

export * from "./atrest.js";
export * from "./constants.js";
export * from "./crypto.js";
export * from "./session.js";
export * from "./identity-challenge-cache.js";
export * from "./handshake.js";
export * from "./handshake-identity.js";
export * from "./handshake-pqc.js";
export * from "./client-handshake.js";
export * from "./anti-replay.js";
export * from "./http-retry.js";
export * from "./providers/index.js";
export * from "./auth/index.js";

export const STLS_CORE_NODE_VERSION = "0.1.16";

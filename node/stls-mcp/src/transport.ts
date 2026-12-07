/**
 * transport.ts
 * ------------
 * Client-side: handshake helpers and a custom `fetch` that transparently
 * encrypts/decrypts requests to the STLS path, for use with
 * StreamableHTTPClientTransport's `fetch` option.
 *
 * Usage flow:
 *   1. One-time STLS handshake against /stls/handshake (or the PQC
 *      variant), to obtain session_id + session_key. See
 *      performClientHandshake()/performPqcClientHandshake().
 *   2. Build the encrypted fetch with createStlsFetch().
 *   3. new StreamableHTTPClientTransport(url, { fetch: stlsFetch }) — the
 *      rest of the MCP client stack (Client, session management, SSE) has
 *      no idea it's talking to an encrypted endpoint.
 *
 * Interception happens at the `fetch` level, below the MCP application
 * layer — exactly the same design as python/stls-mcp's StlsHttpxTransport,
 * just as a plain function instead of a transport class, because the
 * TypeScript SDK's extension point (`fetch?: FetchLike` on
 * StreamableHTTPClientTransportOptions) is itself a plain function, not a
 * pluggable transport object like httpx's.
 *
 * Port of python/stls-mcp/src/stls_mcp/stls_mcp_transport.py.
 */

import {
  HEADER_SESSION_ID,
  StlsEnvelopeDict,
  StlsTransport,
} from "stls-core";
import type { FetchLike } from "@modelcontextprotocol/sdk/shared/transport.js";

import { ERR_IDENTITY_CHALLENGE_REQUIRED, ERR_SESSION_EXPIRED, MCP_STLS_PATH } from "./constants.js";

// performClientHandshake(), performPqcClientHandshake() and
// StlsHandshakeFailed moved to stls-core (client-handshake.ts) as part
// of issue #5 ("Restrict stls-core's public API surface") — getTransport()
// there needs to own resolve+handshake end to end so it never has to hand
// raw key material back to its caller. Re-exported here unchanged: stls-mcp's
// own public API (names, signatures, README samples) is unaffected.
export {
  StlsHandshakeFailed,
  performClientHandshake,
  performPqcClientHandshake,
} from "stls-core";
export type {
  StlsClientSession,
  PerformClientHandshakeOptions,
  PerformPqcClientHandshakeOptions,
} from "stls-core";

// ---------------------------------------------------------------------------
// createStlsFetch() — the FetchLike used by StreamableHTTPClientTransport
// ---------------------------------------------------------------------------

export interface CreateStlsFetchOptions {
  /** Path to intercept and encrypt (default MCP_STLS_PATH). Requests to any other path pass through unmodified. */
  stlsPath?: string;
  /** Underlying fetch to actually perform the (now encrypted) HTTP request. Defaults to the global fetch. */
  fetch?: FetchLike;
  /**
   * Zero-argument async callback that performs a brand new handshake and
   * returns {sessionId, transport}, used to recover from session expiry
   * (idle-TTL or the absolute max-age added in issue #6) with a single
   * automatic retry — same retry-once contract as the Python side's
   * StlsHttpxTransport. undefined (default): no change from before this
   * existed — an expired session is returned to the caller as a plain
   * 401, same as any other error. The caller builds this closure because
   * only it knows which handshake function and credentials apply
   * (performClientHandshake() needs a pre-shared sessionKey;
   * performPqcClientHandshake() needs none) — this function stays
   * provider-agnostic.
   */
  rehandshake?: () => Promise<{ sessionId: string; transport: StlsTransport }>;
  /**
   * Given the server-issued challenge string, returns (sync or async)
   * the headers to merge into the retried request — typically
   * node/stls-identity's IdentityPresenter.onChallenge, passed
   * directly. This package never imports stls-identity; this is a
   * duck type, same posture as identityVerifier on the server side
   * (auth.ts). undefined (default): no change from before this
   * existed — an ERR_IDENTITY_CHALLENGE_REQUIRED 401 just propagates.
   * Independent retry budget from `rehandshake` — a single call can
   * legitimately retry once for session expiry AND once for an
   * identity challenge (two different causes, same "retry exactly
   * once per cause" contract as python/stls-mcp's StlsHttpxTransport).
   */
  identityChallengeHandler?: (challenge: string) => Record<string, string> | Promise<Record<string, string>>;
}

/**
 * Recognizes a 401 response as ERR_SESSION_EXPIRED rather than an
 * authentication 401 (e.g. an invalid API key) — only the former
 * justifies an automatic retry after re-handshake. Mirrors the Python
 * side's _looks_like_session_expired() (stls_mcp_transport.py). Exported
 * for direct unit testing (see tests/transport-retry.smoke.ts) — not a
 * raw-key-material concern (issue #5), just a pure predicate over an
 * already-public error shape.
 */
export async function looksLikeSessionExpired(response: Response): Promise<boolean> {
  try {
    const body = (await response.clone().json()) as { error?: { code?: unknown } } | null;
    return typeof body === "object" && body !== null && body.error?.code === ERR_SESSION_EXPIRED;
  } catch {
    return false;
  }
}

/**
 * Recognizes a 401 response as ERR_IDENTITY_CHALLENGE_REQUIRED and
 * extracts the challenge to sign over — distinct from
 * ERR_SESSION_EXPIRED's own 401 (that one justifies a re-handshake;
 * this one justifies calling identityChallengeHandler and retrying
 * with a signed VerifiablePresentation header instead). Mirrors
 * python/stls-mcp's _looks_like_identity_challenge_required()
 * (stls_mcp_transport.py). Exported for direct unit testing, same
 * reasoning as looksLikeSessionExpired().
 *
 * Returns the challenge string, or undefined if this isn't that error.
 */
export async function looksLikeIdentityChallengeRequired(response: Response): Promise<string | undefined> {
  try {
    const body = (await response.clone().json()) as { error?: { code?: unknown; challenge?: unknown } } | null;
    if (typeof body === "object" && body !== null && body.error?.code === ERR_IDENTITY_CHALLENGE_REQUIRED) {
      return typeof body.error.challenge === "string" ? body.error.challenge : undefined;
    }
    return undefined;
  } catch {
    return undefined;
  }
}

async function requestBodyToText(body: string | Uint8Array | null | undefined): Promise<string> {
  if (body === null || body === undefined) return "";
  if (typeof body === "string") return body;
  if (body instanceof Uint8Array) return Buffer.from(body).toString("utf-8");
  throw new Error(`Unsupported request body type for STLS encryption: ${Object.prototype.toString.call(body)}`);
}

/**
 * Builds a `fetch`-compatible function that transparently encrypts/decrypts
 * requests to the configured STLS path, leaving everything else unchanged
 * (including GET requests used for the SSE long-poll stream).
 *
 * Usage:
 *   const { sessionId, transport } = await performClientHandshake(baseUrl, sessionKey, { clientId });
 *   const stlsFetch = createStlsFetch(sessionId, transport, {
 *     rehandshake: () => performClientHandshake(baseUrl, sessionKey, { clientId }),
 *   });
 *   const client = new Client(...);
 *   const httpTransport = new StreamableHTTPClientTransport(new URL(`${baseUrl}/mcp-stls`), { fetch: stlsFetch });
 *   await client.connect(httpTransport);
 */
export function createStlsFetch(
  sessionId: string,
  transport: StlsTransport,
  options: CreateStlsFetchOptions = {},
): FetchLike {
  const stlsPath = options.stlsPath ?? MCP_STLS_PATH;
  const innerFetch = options.fetch ?? globalThis.fetch;
  const rehandshake = options.rehandshake;
  const identityChallengeHandler = options.identityChallengeHandler;

  // Mutable: a successful rehandshake (below) swaps these for the
  // lifetime of this fetch closure, so every later call — not just the
  // retried one — uses the new session.
  let currentSessionId = sessionId;
  let currentTransport = transport;

  return (url: string | URL, init?: RequestInit): Promise<Response> => doFetch(url, init, false, false);

  async function doFetch(
    url: string | URL,
    init: RequestInit | undefined,
    retried: boolean,
    identityRetried: boolean,
  ): Promise<Response> {
    const targetUrl = url instanceof URL ? url : new URL(url);
    const method = (init?.method ?? "GET").toUpperCase();

    if (targetUrl.pathname !== stlsPath || method !== "POST") {
      // Pass-through for anything not aimed at the STLS path (e.g. GET for
      // SSE, or requests to other endpoints).
      return innerFetch(url, init);
    }

    // ── Encrypt the outgoing body ─────────────────────────────────────────
    let plaintextPayload: unknown;
    try {
      const bodyText = await requestBodyToText(init?.body as string | Uint8Array | null | undefined);
      plaintextPayload = JSON.parse(bodyText);
    } catch (exc) {
      throw new Error(`STLS encryption error (request body): ${(exc as Error).message}`);
    }
    const envelope = currentTransport.encryptJson(plaintextPayload);
    const encryptedBody = JSON.stringify(envelope);

    // Native MCP headers (mcp-session-id, accept, etc.) are preserved; we
    // only add the STLS session header and fix up content-length.
    const headers = new Headers(init?.headers);
    headers.set(HEADER_SESSION_ID, currentSessionId);
    headers.set("content-length", String(Buffer.byteLength(encryptedBody)));

    const response = await innerFetch(url, { ...init, headers, body: encryptedBody });

    // Error responses (4xx/5xx) are always sent in plaintext server-side
    // (see middleware.ts) — never try to decrypt them.
    if (response.status >= 400) {
      if (response.status === 401) {
        if (!retried && rehandshake !== undefined && (await looksLikeSessionExpired(response))) {
          // Not caught here: a rehandshake failure propagates immediately,
          // with no retry — same fail-fast contract as the Python side.
          const next = await rehandshake();
          currentSessionId = next.sessionId;
          currentTransport = next.transport;
          // identityRetried resets to false, not carried forward: the NEW
          // session born from this re-handshake has never presented an
          // identity, regardless of whether the OLD (now-defunct) session
          // already used its one identity retry earlier in this same call
          // chain. Carrying the old value forward made a session that
          // needed BOTH an identity retry and a session-expiry retry (in
          // that order) permanently unable to get the identity retry it
          // still needed on the new session — the 401 then propagated all
          // the way to the caller instead of being retried transparently.
          // Same bug, same fix, as stls-a2a's STLSHttpxTransport (see that
          // package's CHANGELOG, 0.1.20) and the Python side of this file.
          return doFetch(url, init, true, false);
        }

        if (!identityRetried && identityChallengeHandler !== undefined) {
          const challenge = await looksLikeIdentityChallengeRequired(response);
          if (challenge !== undefined) {
            const identityHeaders = await identityChallengeHandler(challenge);
            const retriedHeaders = new Headers(init?.headers);
            for (const [key, value] of Object.entries(identityHeaders)) {
              retriedHeaders.set(key, value);
            }
            return doFetch(url, { ...init, headers: retriedHeaders }, retried, true);
          }
        }
      }
      return response;
    }

    // ── Decrypt the incoming body ─────────────────────────────────────────
    let plaintextResponse: unknown;
    try {
      const responseEnvelope = (await response.json()) as StlsEnvelopeDict;
      plaintextResponse = currentTransport.decryptJson(responseEnvelope);
    } catch (exc) {
      throw new Error(`STLS decryption error (response): ${(exc as Error).message}`);
    }

    const plaintextBody = JSON.stringify(plaintextResponse);
    const outHeaders = new Headers(response.headers);
    outHeaders.delete("content-length");
    outHeaders.delete("content-encoding");
    outHeaders.set("content-length", String(Buffer.byteLength(plaintextBody)));

    return new Response(plaintextBody, {
      status: response.status,
      statusText: response.statusText,
      headers: outHeaders,
    });
  }
}

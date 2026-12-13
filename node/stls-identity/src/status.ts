/**
 * status.ts
 * ---------
 * 1:1 port of python/stls-identity/src/stls_identity/stls_id_status.py.
 *
 * BitstringStatusList backing store. One Redis key per Governing
 * Authority holding a packed bit array, mutated with the same
 * Lua-atomic discipline node/stls-core already uses elsewhere
 * (auth/store.ts's lock script):
 *
 *   - allocateIndex() / revoke() are O(1) atomic Redis operations
 *   - no read-modify-write race across replicas
 *   - the published document (publish()) is a cheap, cacheable
 *     snapshot — not recomputed per verification request
 *
 * MRI (5-minute freshness guarantee): enforced by the CALLER
 * (verifier.ts), which must treat a cached status document older than
 * MRI_SECONDS as untrustworthy and re-fetch — fail-closed.
 */

import { createClient, RESP_TYPES, type RedisClientType } from "redis";
import { gunzipSync, gzipSync } from "node:zlib";
import * as https from "node:https";
import * as dns from "node:dns";
import * as net from "node:net";
import type { IncomingMessage, ClientRequest } from "node:http";
import type { StatusListCredential, VerifiableCredential } from "./models.js";
import { verifyCredentialSignature } from "./signing.js";

export const MRI_SECONDS = 300; // 5 minutes — matches the revocation freshness requirement

// --- SSRF guard (issue #101) ------------------------------------------
//
// fetchStatusBit() fetches a URL an issuer controls (credentialStatus
// .statusListCredential), so it must not be usable to reach an address
// the caller shouldn't be able to reach: loopback, RFC1918/link-local,
// cloud metadata endpoints, etc. Mirrors
// python/stls-identity/src/stls_identity/stls_id_status.py's guard
// exactly (same CIDR tables, dumped from Python's `ipaddress` module),
// with one difference: Node's https.request() accepts a custom `lookup`
// function that becomes the ONLY DNS resolution path used for the real
// connection, so there is no separate "resolve, validate, then let the
// HTTP client re-resolve on its own" step for a DNS-rebinding attacker
// to race — the address that gets validated is the address that gets
// connected to.

const MAX_STATUS_LIST_RESPONSE_BYTES = 10 * 1024 * 1024;

const BLOCKED_IPV4_CIDRS: ReadonlyArray<readonly [string, number]> = [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.0.0.170", 31],
  ["192.0.2.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 4], // multicast
  ["240.0.0.0", 4],
  ["255.255.255.255", 32],
];

const BLOCKED_IPV6_CIDRS: ReadonlyArray<readonly [string, number]> = [
  ["::", 128],
  ["::1", 128],
  ["::ffff:0:0", 96], // covers IPv4-mapped addresses via the IPv4 table above
  ["64:ff9b:1::", 48],
  ["100::", 64],
  ["2001::", 23],
  ["2001:db8::", 32],
  ["2002::", 16],
  ["fc00::", 7],
  ["fe80::", 10],
  ["ff00::", 8], // multicast
];

function ipv4ToUint32(address: string): number {
  const parts = address.split(".").map(Number);
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function ipv6ToBigInt(address: string): bigint {
  let head = address;
  let tail = "";
  const doubleColon = address.indexOf("::");
  if (doubleColon !== -1) {
    head = address.slice(0, doubleColon);
    tail = address.slice(doubleColon + 2);
  }
  const headParts = head ? head.split(":") : [];
  const tailParts = tail ? tail.split(":") : [];
  const missing = 8 - headParts.length - tailParts.length;
  const allParts = [...headParts, ...Array(Math.max(missing, 0)).fill("0"), ...tailParts];
  let result = 0n;
  for (const part of allParts) {
    result = (result << 16n) | BigInt(parseInt(part || "0", 16));
  }
  return result;
}

function isInIpv4Cidr(address: string, network: string, prefixLength: number): boolean {
  const mask = prefixLength === 0 ? 0 : (0xffffffff << (32 - prefixLength)) >>> 0;
  return (ipv4ToUint32(address) & mask) === (ipv4ToUint32(network) & mask);
}

function isInIpv6Cidr(address: string, network: string, prefixLength: number): boolean {
  const full = (1n << 128n) - 1n;
  const mask = prefixLength === 0 ? 0n : (full << BigInt(128 - prefixLength)) & full;
  return (ipv6ToBigInt(address) & mask) === (ipv6ToBigInt(network) & mask);
}

/** Exported for direct unit testing of the guard's address logic. */
export function isPublicAddress(address: string): boolean {
  if (net.isIPv4(address)) {
    return !BLOCKED_IPV4_CIDRS.some(([network, prefix]) => isInIpv4Cidr(address, network, prefix));
  }
  if (net.isIPv6(address)) {
    return !BLOCKED_IPV6_CIDRS.some(([network, prefix]) => isInIpv6Cidr(address, network, prefix));
  }
  return false;
}

/**
 * Resolves `host` and throws if ANY resolved address is non-public.
 * Called up front so a request to a loopback/private/metadata host is
 * rejected before any network connection is attempted at all — exported
 * so tests can exercise the guard directly without going through the
 * full HTTP fetch. Mirrors stls_id_status.py's _resolve_safe_address().
 */
export async function assertHostResolvesToPublicAddress(host: string): Promise<void> {
  const addresses = await dns.promises.lookup(host, { all: true, verbatim: true });
  for (const { address } of addresses) {
    if (!isPublicAddress(address)) {
      throw new Error(`refusing to fetch from ${host}: resolves to non-public address ${address}`);
    }
  }
}

type SafeLookupCallback = (
  err: NodeJS.ErrnoException | null,
  address: string | dns.LookupAddress[],
  family?: number,
) => void;

/**
 * Custom resolver passed as https.request()'s `lookup` option: this is
 * the ONLY DNS resolution the real connection ever performs, and it
 * validates every candidate address before handing any of them back —
 * so the address Node connects to is always the address that was
 * checked, with no window for the name to re-resolve differently in
 * between (DNS rebinding).
 */
function safeLookup(hostname: string, options: dns.LookupOptions & { all?: boolean }, callback: SafeLookupCallback): void {
  dns.lookup(hostname, { all: true, verbatim: true }, (err, addresses) => {
    if (err) {
      callback(err, "");
      return;
    }
    const resolved = addresses as unknown as dns.LookupAddress[];
    for (const { address } of resolved) {
      if (!isPublicAddress(address)) {
        callback(
          Object.assign(new Error(`refusing to connect to non-public address ${address} for host ${hostname}`), {
            code: "ESTLSUNSAFEADDR",
          }) as NodeJS.ErrnoException,
          "",
        );
        return;
      }
    }
    if (options.all) {
      callback(null, resolved);
      return;
    }
    const chosen = resolved[0];
    callback(null, chosen.address, chosen.family);
  });
}

type RequestFn = (options: https.RequestOptions, callback: (res: IncomingMessage) => void) => ClientRequest;

function statusListKey(authorityId: string): string {
  return `stls:identity:statuslist:${authorityId}`;
}

function nextIndexKey(authorityId: string): string {
  return `stls:identity:statuslist:${authorityId}:next_index`;
}

// Lua: atomically grow the bitstring (if needed) and set a single bit.
//
// NOTE: Redis embeds Lua 5.1, which has NO `//` floor-division operator
// (that's Lua 5.3+) — using it fails at script-compile time with
// "unexpected symbol near '/'". math.floor(a / b) is the 5.1-compatible
// equivalent. This string is copied byte-for-byte from the Python
// port's _SET_BIT_LUA: Redis runs the SAME embedded Lua regardless of
// which language's client submitted the EVAL, so there is nothing
// language-specific to port here beyond the client call convention.
const SET_BIT_LUA = `
local key = KEYS[1]
local index = tonumber(ARGV[1])
local byte_index = math.floor(index / 8)
local needed_len = byte_index + 1
local cur_len = redis.call('STRLEN', key)
if cur_len < needed_len then
    redis.call('SETRANGE', key, needed_len - 1, '\\0')
end
redis.call('SETBIT', key, index, 1)
return 1
`;

/** One instance per Governing Authority (i.e. per deployment). */
export class StatusListManager {
  private readonly listKey: string;
  private readonly nextIndexKey: string;

  constructor(
    private readonly client: RedisClientType,
    authorityId: string,
  ) {
    this.listKey = statusListKey(authorityId);
    this.nextIndexKey = nextIndexKey(authorityId);
  }

  /**
   * Called once per credential, at issuance time. INCR is atomic — no
   * two credentials ever collide on the same statusListIndex, even
   * across concurrent issuers.
   */
  async allocateIndex(): Promise<number> {
    const next = await this.client.incr(this.nextIndexKey);
    return next - 1;
  }

  async revoke(index: number): Promise<void> {
    await this.client.eval(SET_BIT_LUA, { keys: [this.listKey], arguments: [String(index)] });
  }

  async isRevoked(index: number): Promise<boolean> {
    const bit = await this.client.getBit(this.listKey, index);
    return bit === 1;
  }

  /**
   * Returns [base64url-encoded gzip bitstring, generatedAt] ready to
   * drop into StatusListCredential.encodedList. Call this from a
   * periodic background task and cache the result — verifiers must
   * never trigger a fresh Redis read per-request.
   */
  async publish(): Promise<{ encodedList: string; generatedAt: Date }> {
    // The bitstring is arbitrary binary data (SETBIT/SETRANGE operate on
    // its raw bytes directly, same as the Python port's
    // decode_responses=False client) — a plain `.get()` would decode it
    // as UTF-8 and corrupt any byte that isn't valid UTF-8. `withTypeMapping`
    // requests the raw Buffer reply instead, just for this one call.
    const raw =
      (await this.client.withTypeMapping({ [RESP_TYPES.BLOB_STRING]: Buffer }).get(this.listKey)) ??
      Buffer.alloc(0);
    const compressed = gzipSync(raw);
    return { encodedList: compressed.toString("base64url"), generatedAt: new Date() };
  }
}

/**
 * Raw HTTP fetch + JSON parse shared by the signed and unsigned paths
 * below — the SSRF guard (scheme check, address resolution, redirect
 * rejection, size cap) lives here exactly once. Mirrors
 * stls_id_status.py's `_fetch_status_list_payload()` (issue #113).
 */
async function fetchStatusListPayload(
  statusListUrl: string,
  requestFn: RequestFn,
): Promise<Record<string, unknown>> {
  const url = new URL(statusListUrl);
  if (url.protocol !== "https:") {
    throw new Error(`unsupported scheme for status list URL: ${url.protocol} (https: required)`);
  }
  await assertHostResolvesToPublicAddress(url.hostname);

  const body = await new Promise<Buffer>((resolve, reject) => {
    const req = requestFn(
      {
        hostname: url.hostname,
        port: url.port || 443,
        path: `${url.pathname}${url.search}`,
        method: "GET",
        lookup: safeLookup,
        servername: url.hostname,
        headers: { Host: url.hostname },
        timeout: 10_000,
      },
      (res) => {
        const status = res.statusCode ?? 0;
        if (status >= 300 && status < 400) {
          res.resume();
          reject(new Error(`fetchStatusBit: GET ${statusListUrl} returned a redirect (${status}) — not following`));
          return;
        }
        if (status < 200 || status >= 300) {
          res.resume();
          reject(new Error(`fetchStatusBit: GET ${statusListUrl} failed with status ${status}`));
          return;
        }
        const chunks: Buffer[] = [];
        let total = 0;
        res.on("data", (chunk: Buffer) => {
          total += chunk.length;
          if (total > MAX_STATUS_LIST_RESPONSE_BYTES) {
            req.destroy();
            reject(
              new Error(
                `status list response from ${statusListUrl} exceeds ${MAX_STATUS_LIST_RESPONSE_BYTES} bytes — aborting`,
              ),
            );
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => resolve(Buffer.concat(chunks)));
        res.on("error", reject);
      },
    );
    req.on("error", reject);
    req.on("timeout", () => req.destroy(new Error(`fetchStatusBit: GET ${statusListUrl} timed out`)));
    req.end();
  });

  return JSON.parse(body.toString("utf-8")) as Record<string, unknown>;
}

function statusBitFromEncodedList(encodedList: string, index: number, statusListUrl: string): boolean {
  if (!encodedList) {
    throw new Error(`empty or missing encodedList at ${statusListUrl}`);
  }
  const decompressed = gunzipSync(Buffer.from(encodedList, "base64url"));
  const byteIdx = Math.floor(index / 8);
  const bitIdx = index % 8;
  if (decompressed.length <= byteIdx) {
    return false;
  }
  return ((decompressed[byteIdx] >> (7 - bitIdx)) & 1) === 1;
}

/**
 * Given a CredentialProof.verificationMethod id, resolves the Ed25519
 * public key (raw 32 bytes) that should have signed it, or null if
 * unknown/untrusted. Mirrors stls_id_status.py's `KeyResolver` (issue
 * #113).
 */
export type StatusListKeyResolver = (verificationMethodId: string) => Promise<Uint8Array | null>;

/**
 * Fetches a StatusListCredential and verifies its signature before
 * trusting anything in it — the authenticated counterpart of a plain
 * fetchStatusListPayload() call. Throws on an unsigned document, an
 * unresolvable signer, or a bad signature: a status list is either
 * genuinely authenticated end to end, or this never returns one.
 */
async function fetchVerifiedStatusListCredential(
  statusListUrl: string,
  keyResolver: StatusListKeyResolver,
  requestFn: RequestFn,
): Promise<StatusListCredential> {
  const payload = await fetchStatusListPayload(statusListUrl, requestFn);
  const credential = payload as unknown as StatusListCredential;
  const proof = credential.proof;
  if (!proof) {
    throw new Error(
      `status list at ${statusListUrl} is unsigned, but a keyResolver was provided — refusing to trust an unauthenticated status list`,
    );
  }
  const publicKey = await keyResolver(proof.verificationMethod);
  if (!publicKey) {
    throw new Error(`unknown or untrusted status list signer: ${proof.verificationMethod}`);
  }
  if (!verifyCredentialSignature(credential, publicKey)) {
    throw new Error(`status list signature verification failed for ${statusListUrl}`);
  }
  return credential;
}

/**
 * Verifier-side inverse of publish(): fetches a published
 * StatusListCredential over HTTP and checks a single bit. Only works
 * against a document actually produced by publish() (or wire-compatible
 * with it).
 *
 * Throws on fetch failure or a missing/empty encodedList — fails
 * loudly rather than silently treating "couldn't check" as "not
 * revoked", same fail-closed posture as verifier.ts's MRI staleness
 * check.
 *
 * SSRF-hardened (issue #101): https-only, every candidate address is
 * checked against the blocklist before any connection and again, via
 * `lookup`, at connect time (see safeLookup() above); redirects are
 * rejected rather than followed; the response body is capped at
 * MAX_STATUS_LIST_RESPONSE_BYTES. `requestFn` is test-only, for
 * injecting a fake transport (same role as fetch_status_bit()'s
 * `transport` param on the Python side) — production code must never
 * pass it.
 *
 * `keyResolver` (issue #113): omitting it (undefined, the default) is
 * the LEGACY, UNAUTHENTICATED path — kept only so no existing caller
 * breaks, NOT a recommended way to call this; every call on this path
 * logs a console.warn (not silent — external review finding,
 * 2026-12). Pass it to have the document fetched AS a
 * StatusListCredential and its signature verified before the bit is
 * read — an unsigned or wrongly-signed document is then rejected
 * outright instead of being trusted blindly.
 */
export async function fetchStatusBit(
  statusListUrl: string,
  index: number,
  options?: { requestFn?: RequestFn; keyResolver?: StatusListKeyResolver },
): Promise<boolean> {
  const requestFn = options?.requestFn ?? (https.request as unknown as RequestFn);
  if (options?.keyResolver) {
    const credential = await fetchVerifiedStatusListCredential(statusListUrl, options.keyResolver, requestFn);
    return statusBitFromEncodedList(credential.encodedList, index, statusListUrl);
  }
  console.warn(
    `fetchStatusBit(${statusListUrl}): no keyResolver given — reading this status list ` +
      "UNAUTHENTICATED (legacy pre-#113 behavior). A compromised or spoofed status-list host " +
      "could serve an arbitrary answer undetected. Pass keyResolver to verify its signature instead.",
  );
  const payload = await fetchStatusListPayload(statusListUrl, requestFn);
  const encodedList = (payload as { encodedList?: string }).encodedList ?? "";
  return statusBitFromEncodedList(encodedList, index, statusListUrl);
}

/**
 * Ready-to-use status resolver for request-verifier.ts — fetches the
 * credential's OWN issuer-published status list
 * (credentialStatus.statusListCredential) and checks its bit. Works
 * for any credential whose issuer publishes a StatusListCredential in
 * this shape, not just this deployment's own.
 *
 * `keyResolver` (issue #113): omitting it is the LEGACY,
 * UNAUTHENTICATED path (see fetchStatusBit()'s own doc comment; this
 * branch delegates to it, so the same console.warn fires) — freshness
 * (`fetchTime`) is then just this process's fetch-time clock. Pass it
 * to have freshness come from the status list's own signed
 * `validFrom` instead, with signature verification before the bit is
 * trusted — see fetchVerifiedStatusListCredential().
 */
export async function fetchRemoteCredentialStatus(
  credential: VerifiableCredential,
  options?: { requestFn?: RequestFn; keyResolver?: StatusListKeyResolver },
): Promise<{ fetchTime: Date; isRevoked: boolean }> {
  const url = credential.credentialStatus.statusListCredential;
  const index = credential.credentialStatus.statusListIndex;
  const requestFn = options?.requestFn ?? (https.request as unknown as RequestFn);

  if (!options?.keyResolver) {
    const isRevoked = await fetchStatusBit(url, index, { requestFn });
    return { fetchTime: new Date(), isRevoked };
  }

  const statusCredential = await fetchVerifiedStatusListCredential(url, options.keyResolver, requestFn);
  const isRevoked = statusBitFromEncodedList(statusCredential.encodedList, index, url);
  return { fetchTime: new Date(statusCredential.validFrom), isRevoked };
}

/** Convenience matching stls-core's own createClient + connect pattern. */
export async function connectStatusListRedis(url: string): Promise<RedisClientType> {
  const client: RedisClientType = createClient({ url });
  await client.connect();
  return client;
}

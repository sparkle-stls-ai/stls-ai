# Changelog

All notable changes to **stls-mcp (Node.js)** are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
Versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.1.16] — 2026-12-13

Version-only bump, no `.ts` source changes — kept aligned with
[`python/stls-mcp` 0.1.16](../../python/stls-mcp/CHANGELOG.md)
(issue #115), which fixed `RedisSessionCache`'s synchronous-`redis-py`
blocking bug on the Python side only. `node/stls-mcp`'s session
handling has always been `async`-native — Node never had this bug
class to begin with.

---

## [0.1.15] — 2026-12-12

1:1 port of [`python/stls-mcp` 0.1.15](../../python/stls-mcp/CHANGELOG.md) (issues #99, #106, #100).

### Added
- `createSecureMcpApp()`'s new `antiReplay` option (issue #100),
  threaded through to `encryptedHandler()`'s matching option: rejects
  an encrypted message whose envelope IV has already been seen, within
  the configured window, for its session. `undefined` (default) =
  disabled, zero behavior change. Checked AFTER `decryptJson()` has
  already confirmed the envelope is cryptographically authentic, same
  ordering as the existing identity-presentation challenge check.
- `handshake-pqc.ts`'s long-term identity signature (issue #99) and
  version negotiation (issue #106) apply automatically to this
  package's PQC handshake route — no code change needed here: both
  are resolved from environment variables inside `stls-core`'s
  `performPqcHandshake()` itself, the same `undefined`-means-env-default
  convention already used for the identity-presentation challenge
  cache.
- `tests/anti-replay.smoke.ts` (4 checks, mirrors
  `python/stls-mcp/tests/test_stls_mcp_anti_replay.py`): confirms an
  exact-byte replay is rejected while two fresh encryptions of the same
  logical payload both succeed, scoped per session.

## [0.1.14] — 2026-12-12

1:1 port of [`python/stls-mcp` 0.1.14](../../python/stls-mcp/CHANGELOG.md) (issue #105).

### Added
- `createSecureMcpApp()`'s `identityChallengeCache` option and
  `wrapWithAuth()`'s `identityChallenges` option (issue #105): lets a
  caller share ONE `PendingChallengeCacheBase` instance across both of
  `createSecureMcpApp()`'s internal `wrapWithAuth()` calls (plain and
  STLS exposures), instead of each building its own separate cache —
  previously true even for the in-memory default, now consolidated to
  one, and matters for real when `IDENTITY_CHALLENGE_CACHE_BACKEND=redis`
  opens a Redis connection per instance. `undefined` (default) =
  unchanged behavior: one is built automatically (via
  `PendingChallengeCacheFactory.build()`), only when `identityVerifier`
  is actually configured.
- `checkIdentity()`'s internal challenge-cache calls (`pop`/`issue`/
  `restoreIfAbsent`) are now `await`ed, so it works correctly against
  either the synchronous in-memory `PendingChallengeCache` (resolves
  immediately, no behavior change) or the async
  `RedisPendingChallengeCache`.

### Dependencies
- `stls-core@0.1.15` — `PendingChallengeCacheFactory`/
  `PendingChallengeCacheBase`/`RedisPendingChallengeCache` (issue #105).

---

## [0.1.13] — 2026-12-11

1:1 port of `python/stls-mcp` 0.1.13.

### Fixed
- `checkIdentity()` (issue #103): the pending identity-challenge cache
  now uses `stls-core`'s `PendingChallengeCache` instead of a plain
  `Map`. Closes a TOCTOU race where two concurrent requests for the
  same `sessionId`, both carrying the same already-signed
  presentation for the still-cached challenge, could both read it
  before either popped it and both independently pass verification —
  the challenge is now popped (atomically, as the read itself) BEFORE
  verification runs, not after it succeeds. Also bounds the cache
  (`STLS_IDENTITY_CHALLENGE_CACHE_MAX`, default 4096, LRU eviction),
  closing a memory-exhaustion vector from sessions that trigger a
  challenge and never complete it.

---

## [0.1.12] — 2026-12-07

1:1 port of `python/stls-mcp` 0.1.12.

### Fixed

- `createStlsFetch()`'s client-side retry logic could permanently deny
  a brand-new session its own, legitimately-needed identity-challenge
  retry. The bug: when a session-expiry retry fires
  (`ERR_SESSION_EXPIRED`, -32004 — the session is invalidated and a
  fresh one is re-handshaked from scratch via `rehandshake`), the
  `identityRetried` flag from the OLD, now-defunct session was carried
  forward into the recursive call for the NEW session. A new session
  has never presented an identity, regardless of whether the old one
  already used its one identity-challenge retry earlier in the same
  call chain — but with the stale flag already `true`, the new
  session's own `ERR_IDENTITY_CHALLENGE_REQUIRED` (-32005) 401 was no
  longer retried and propagated straight to the caller instead.
  Same root cause, same fix, as `stls_a2a`'s `STLSHttpxTransport` (see
  that package's CHANGELOG, 0.1.20) and the Python side of this
  package. `doFetch()`'s session-expiry retry branch now resets
  `identityRetried` to `false`, instead of carrying the old session's
  value forward. (`src/transport.ts`)

## [0.1.11] — 2026-11-28

1:1 port of `python/stls-mcp` 0.1.11 (issue #80).

### Added

- `createSecureMcpApp()` gained `enablePlainEndpoint?: boolean` and
  `enableSecureEndpoint?: boolean` options (both default `true`), mirroring
  python/stls-mcp's `create_secure_mcp_app()`. `enableSecureEndpoint: false`
  drops `stlsPath` and both handshake endpoints from the dispatcher;
  `enablePlainEndpoint: false` drops `plainPath`. Throws at setup time if
  both end up `false`.

## [0.1.10] — 2026-11-27

1:1 port of `python/stls-mcp` 0.1.10 (issue #74): authorization scope
was never propagated from identity verification to the tool/action
executor. `checkIdentity()` (auth.ts, `#46`'s identity gate) checked
`.ok` and discarded everything else, leaving the actual MCP tool
callback with no way to see what the caller was verified to be
delegated to do.

The mechanism differs from Python's, deliberately: Node's Fetch-API
`Request` has no `request.state`-equivalent mutable slot, and
`encryptedHandler()` builds a genuinely new `Request` once it decrypts
the body, which also deletes `X-STLS-Session-ID` itself before that
(middleware.ts — "STLS-only header, meaningless to innerHandle"). So
`checkIdentity()` now mirrors the session id under a second,
internal-only header (never sent or received over the wire) that
*does* survive into `extra.requestInfo.headers` for a tool callback —
see `identity-context.ts`'s module docstring for the full chain, and
`tests/identity-context.smoke.ts` for a test against the REAL
`checkIdentity()`/`encryptedHandler()` path, not a hand-rolled stand-in
(this is exactly the kind of thing that looks right until you actually
run it: the first version of this fix assumed the session header
survived unchanged, and the test caught that it doesn't).

### Added

- `identity-context.ts` (new): `VerifiedIdentityStore`,
  `getVerifiedIdentity(store, extra)`, `requireScope(store, extra,
  expected)` — meant to run as the first line of a tool callback.
  `requireScope()` fails closed (`ScopeMismatchError`) whenever there's
  no verified identity, no delegated scope, or a mismatched parameter.
- `IdentityVerifierLike.verifyRequest()`'s return type now includes
  optional `requestorDid`/`grantorDid`/`scope`, matching
  `python`/`node` `stls-identity`'s `PresentationVerificationResult`.
- `wrapWithAuth()`'s `WrapWithAuthOptions` and `createSecureMcpApp()`'s
  `CreateSecureMcpAppOptions` both gained an optional `identityStore`
  — pass the SAME `VerifiedIdentityStore` instance to both it and
  whatever tool handlers call `getVerifiedIdentity`/`requireScope`.
  `undefined` (default): the identity check still runs as before, its
  result just isn't retained for any tool to read back — no behavior
  change for callers that don't pass one.
- `HEADER_VERIFIED_SESSION_ID` (constants.ts) — the internal-only
  header described above.

## [0.1.9] — 2026-11-27

No `.ts` source changes. Version bump only, to stay numerically aligned
with `python/stls-mcp` 0.1.9 (issue #65's audit) — that fix was
Python-only: two dead `try/except ImportError` guards around mandatory
`stls_core` imports (`AuthConfig`, `HANDSHAKE_PATH`/`HANDSHAKE_PQC_PATH`).
`node/stls-mcp` was checked for the same issue during that audit and
confirmed already clean (no dynamic/guarded imports at all, all three
`package.json` dependencies genuinely mandatory) — nothing to fix here.

## [0.1.8] — 2026-11-27

Brings the DID/VC identity-presentation hook (issue #15 gap #1,
already in `python/stls-a2a`) to `stls-mcp` — issue #46, now unblocked
by `node/stls-identity` (issue #47). Direct port of the same change in
`python/stls-mcp` 0.1.8.

### Added

- `createSecureMcpApp({..., identityVerifier})` — optional, duck-typed
  DID/VC identity check, additional to and strictly after
  `apiKeyManager`/`auth`. Implemented in `wrapWithAuth()`'s
  `checkIdentity()` (`auth.ts`): mints a challenge on first contact per
  STLS session (`HEADER_SESSION_ID` from `stls-core`), returns
  `401 ERR_IDENTITY_CHALLENGE_REQUIRED` (-32005) with the challenge,
  then verifies the presented `X-STLS-Identity-Presentation` header
  against the cached challenge on retry. Scoped to `MCP_STLS_PATH` in
  practice (no session header on the plain path). `undefined` (default)
  = zero behavior change.
- `createStlsFetch(..., { identityChallengeHandler })` — client-side
  retry-once on `ERR_IDENTITY_CHALLENGE_REQUIRED`, independent retry
  budget from the existing session-expiry retry.
- `constants.ERR_IDENTITY_CHALLENGE_REQUIRED` (-32005, same value as
  Python's) and `HEADER_IDENTITY_PRESENTATION`
  (`X-STLS-Identity-Presentation`, hardcoded literal — never imported
  from `stls-identity`, preserving the one-way dependency rule).

### Fixed

- `wrapWithAuth()`'s early-return guard only checked `apiKeyManager`/
  `auth` — an `identityVerifier` configured alone would never even
  engage the gate. Same fix as `python/stls-mcp`'s
  `_AuthGateASGI._gate_enabled()`.

## [0.1.7] — 2026-11-19

No `.ts` source changes. Picks up `node/stls-core` 0.1.10 (`file:../stls-core`)
and documents the cross-process `arqit_py` device-identity conflict
fixed there (issue #38) in this README's Arqit notes —
`ARQIT_PY_DEVICE_ROLE=consumer` and the new device-level owner lock
are read inside the Python sidecar's own
`KeySessionProviderFactory.get_session_provider()`, so a Node-fronted
`arqit_py` SERVER session picks up both automatically.

## [0.1.6] — 2026-11-17

No code changes in `src/` — two unrelated updates bundled in this
release:

- Picks up the widened handshake proof via its `stls-core` dependency
  (issue #36, see
  [`node/stls-core` 0.1.9](../stls-core/CHANGELOG.md)) — a breaking
  wire change, published together so an install never pairs a pre-fix
  `stls-core` with this package.
- Bumps the transitive `@hono/node-server` dependency (pulled in by
  `@modelcontextprotocol/sdk`, not used directly by this package's own
  code) from 2.1.5 to 2.1.9, resolving two moderate advisories: an
  unhandled `ECONNRESET` on a WebSocket upgrade crashing the process
  ([GHSA-qv5m-9pm6-hqp3](https://github.com/advisories/GHSA-qv5m-9pm6-hqp3))
  and a backslash-as-path-separator bypass of reverse-proxy path-based
  access control
  ([GHSA-jpvv-r467-5p4w](https://github.com/advisories/GHSA-jpvv-r467-5p4w)).

### Security

- `stls-core` picked up at its newly-published, widened-handshake-proof
  version.
- `@hono/node-server` 2.1.5 → 2.1.9 (transitive) — two moderate CVEs
  fixed, `npm audit fix` with no breaking change.

---

## [0.1.5] — 2026-11-13

Adds client-side retry-on-expiry (issue #6, second increment), mirroring
[`python/stls-mcp` 0.1.5](../../python/stls-mcp/CHANGELOG.md). The first
increment (server-side absolute max-age) needed no change here — it's
shared transparently via `stls-core` 0.1.7's `SessionCacheFactory`.
Additive — every existing caller of `createStlsFetch()` without the new
`rehandshake` option keeps today's exact behavior.

### Added

- **`createStlsFetch(..., { rehandshake })`** — optional zero-argument
  async callback that performs a brand new handshake and returns
  `{sessionId, transport}`. On a `401` response whose body carries the
  new `ERR_SESSION_EXPIRED` code and no prior retry has happened yet,
  the returned `fetch` calls it, swaps its internal session state for
  the lifetime of that closure, and retries the original request
  exactly once — same retry-once, fail-fast contract as the Python
  side (a rehandshake failure, or the retried request also coming back
  expired, propagates/returns immediately, no loop).
- **`ERR_SESSION_EXPIRED = -32004`** (`constants.ts`, same numeric value
  and meaning as the Python side's constant). `encryptedHandler` now
  raises it explicitly (still `401`) when the session cache has no
  entry for the given session_id, instead of the generic `-32600`
  every other `4xx` `StlsMcpError` still uses. `StlsMcpError` gained an
  optional `code` constructor parameter to carry this through.
- **`looksLikeSessionExpired()`** (`transport.ts`, exported) —
  distinguishes the above from an unrelated `401` (e.g. an auth-layer
  rejection), so only the former triggers the automatic retry.
- **`tests/transport-retry.smoke.ts`** (`npm run test:transport-retry-smoke`)
  — calls `encryptedHandler`'s returned function directly as
  `createStlsFetch`'s `fetch` option (no real HTTP server/port needed,
  same "just a function call" architecture `middleware.ts` already
  uses), proving the client and server sides actually agree on the
  wire format, not a hand-crafted mock of it.

### Note

- `node/stls-mcp` has no `SecureToolsetManager`/`create_stls_mcp_toolset()`
  equivalent (no ADK-toolset convenience layer exists on this side) —
  `rehandshake` must be passed explicitly by whoever calls
  `createStlsFetch()` directly (see `tests/vault-client.ts` for the
  pattern). `node/stls-a2a` still doesn't exist as a package.

## [0.1.4] — 2026-11-12

Tracks [`stls-core`](../../node/stls-core/CHANGELOG.md) 0.1.5 (issue #5,
"Restrict stls-core's public API surface"). No change to this package's
own public API.

### Changed

- `transport.ts`'s `performClientHandshake()`/`performPqcClientHandshake()`/
  `StlsHandshakeFailed` moved to `stls-core` (generic STLS-protocol
  handshake, no MCP-specific knowledge) and are now re-exported here
  unchanged — same names, same signatures, same behavior.

---

## [0.1.3] — 2026-11-10

Packaging-only release: no functional changes. Version bump to align
with [`python/stls-mcp`](../../python/stls-mcp/CHANGELOG.md) 0.1.3 and
to enable the first publish to npm.

---

## [0.1.2] — 2026-10-19

### Fixed (follow-up, 2026-10-23 — concurrent `arqit_py` sessions)

Concurrent `arqit_py` MCP sessions against one long-running server
could get cross-wired (a client's key ending up checked against a
*different* session's handshake) once `node/stls-core`'s
`_ARQIT_PY_START_LOCK`/`hintKid` fixes stopped them from deadlocking
first (see `node/stls-core/CHANGELOG.md`). Fixed by threading a `kid`
hint through `performClientHandshake()`:

- `transport.ts`: `PerformClientHandshakeOptions` gained an optional
  `kid?: string`, threaded into `generateHandshakeRequest()`.
- `samples/client/12_client_mcp_ms/client_multi_session.ts` and
  `client_multi_server.ts`, plus `tests/vault-client.ts` (for
  consistency): all now pass their already-resolved `kid` through
  instead of discarding it.

Confirmed fixed: re-ran `client_multi_session.ts` with genuinely
concurrent sessions — 3/3 then 6/6 clean passes, 0 errors.

### Fixed

- **`encryptedHandler()` double-encrypted HTTP-level error responses** —
  when the inner MCP SDK handler returned a raw HTTP error (400/406/415,
  etc.) not raised as `StlsMcpError`, the middleware still encrypted it
  before returning it on `/mcp-stls`. The client (`transport.ts`)
  already assumed any status ≥ 400 arrives in plaintext and skipped
  decryption, so the caller received an undecryptable ciphertext
  envelope instead of the real JSON-RPC error. Fixed by returning the
  inner response as-is, in plaintext, whenever its status is ≥ 400 —
  matching the assumption the client already encoded.
- **`STLS_MCP_NODE_VERSION`** constant was stale at `"0.1.0"`; now tracks
  the package version.

### Security

- Root `.gitignore` now excludes `aq-*.json` (Arqit device/identity files,
  containing realm credentials and MQTT broker secrets in plaintext) and
  `arqit_utility/` (proprietary Arqit SKA-Platform example code) so they
  are never committed alongside the package.

### Changed

- `wrapWithAuth()`'s `ApiKeyManager` path now logs auth denials
  (`console.warn`) and backend exceptions (`console.error`) instead of
  failing silently — matching the logging already present on the Python
  side (`stls_mcp_auth.py`).

### Added

- **`.env.example`** — this package had none; added, documenting every
  environment variable actually read by `src/` and `tests/` (MCP server
  host/port/paths, Key Provider, Arqit sidecar, Session Cache, Auth,
  Redis/PostgreSQL, test-script target URLs).

### Fixed (found running the suite, 2026-10-19)

- **`tests/run-interop-tests.sh` defaulted `PYTHON_VENV` to
  `python/stls-mcp/.venv/bin/python`**, a venv the script's own CI
  (`.github/workflows/stls-mcp-node-interop.yml`) never creates — CI
  always installs both `stls_core` and `stls_mcp` into the single shared
  `python/stls-core/.venv` and passes that path explicitly. Running the
  script locally with no `PYTHON_VENV` override (exactly as its own
  "Usage" section documents) silently used whatever stale
  `python/stls-mcp/.venv` happened to exist on disk instead — in this
  environment, an old editable install left over from before this
  project was migrated from a differently-named checkout, pointing
  `import stls_mcp` at a **different, unrelated repository** entirely
  (same package name, stale `0.1.1` source, no error raised). Fixed the
  default to `python/stls-core/.venv/bin/python`, matching CI, and
  updated the header comment accordingly. Re-ran the full suite relying
  only on the new default (no `PYTHON_VENV` set): all 6 applicable steps
  passed cleanly end-to-end (step 7, real Arqit peering, auto-skipped —
  no credentials in this environment, same as CI).
- **Step `[7/7]` (real Arqit peering) could never actually pass once
  `stls_mcp` is installed in the same venv as the `arqit_py` wheels** —
  the Arqit SDK wheels declare `jwt==1.3.1` (`python-jwt`, providing
  `jwt.JWT`), while `mcp` (a `stls_mcp` dependency) pulls in `PyJWT`.
  Both packages install to the same top-level `jwt/` import path in
  `site-packages`, so whichever is installed last silently overwrites
  the other's files; with `stls_mcp` installed after `stls_core[arqit_py]`
  (as this suite's own setup does), the two `arqit_sidecar.py` processes
  in step 7 failed with `ImportError: cannot import name 'JWT' from
  'jwt'` — a dependency conflict masquerading as a peering failure,
  with the real Arqit cloud never even reached. Fixed by giving the
  sidecar processes their own interpreter, `python/stls-core/.venv-arqit-sidecar`
  (`stls_core[dev,arqit_py]` only, never `mcp`/`stls_mcp`/`PyJWT`), via
  the new `ARQIT_SIDECAR_PYTHON` variable (documented in the script's
  header, with the exact one-time setup commands). Verified against the
  real Arqit SKA-Platform™ cloud with this repo's own provisioned device
  pair: both devices authenticated, bilocation + P2P key agreement
  succeeded, full MCP session (discovery + all 5 tools + the resource +
  both prompts) over the real `arqit_py`-derived STLS session — all 7
  steps passing end-to-end in one run, not just 6.

## [0.1.0] — 2026-10-18

First release: a TypeScript port of `python/stls-mcp`, built on
`node/stls-core` (already ported and CI-verified). Secures Node MCP
servers/clients while interoperating byte-for-byte, and protocol-for-
protocol, with existing Python `stls-mcp` servers/clients.

### Investigated first: what does the TypeScript MCP SDK actually offer?

Before writing any code, installed `@modelcontextprotocol/sdk` (v1.32.1)
in an isolated sandbox and read its `.d.ts` files directly, rather than
assuming the Python architecture would transfer as-is:

- **Server**: `WebStandardStreamableHTTPServerTransport.handleRequest(req: Request): Promise<Response>`
  is pure Web Standard — no ASGI scope to synthesize. The SDK's own
  stateless example creates a fresh `McpServer` + transport per request;
  there is no supported way to `connect()` one `McpServer` to many
  transports sequentially (confirmed by reading both the stateless and
  the stateful official examples — the stateful one also calls a
  `getServer()` factory fresh per logical session, just keeps the result
  around for that session's lifetime instead of per-request).
- **Client**: `StreamableHTTPClientTransport` accepts `fetch?: FetchLike`
  (`(url, init?) => Promise<Response>`) in its constructor — the exact
  Node equivalent of Python's `httpx_client_factory` extension point.
- **No Node equivalent of Google ADK** exists, so
  `stls_mcp_secure_toolset.py` (288 lines, ADK-specific) has no Node
  port — LangChain.js/Vercel AI SDK already support a custom `fetch`
  natively.

These findings drove two deliberate architectural decisions, not literal
1:1 ports:

1. `createSecureMcpApp()` returns a Web-standard
   `(Request) => Promise<Response>` handler (portable to Deno/Bun/
   Cloudflare Workers), with `toNodeRequestListener()` as a thin
   `node:http` convenience wrapper — mirroring the SDK's own split
   between `WebStandardStreamableHTTPServerTransport` and
   `StreamableHTTPServerTransport`. Confirmed with the user before
   implementation (the alternatives considered — a required Express app,
   or a Node-http-only listener with no portable core — were rejected in
   favor of this one).
2. Both the plain and STLS paths call ONE shared `innerHandle` function
   directly, never through a router. This makes `_ExactMountPathNormalizer`
   and ASGI-scope path-rewriting (needed in Python to work around a
   Starlette `Mount` quirk) entirely unnecessary here — there is no
   second dispatch step that could ever send a decrypted request to the
   wrong place.

### Added

- **`constants.ts`** — direct port of `stls_mcp_constants.py`: `MCP_PLAIN_PATH`,
  `MCP_STLS_PATH`, MCP header names, STLS extension discovery keys.
- **`server.ts`** — `createSecureMcpApp(getServer, keySessionProvider, options)`:
  assembles the full handler (plain + STLS + handshake + optional PQC
  handshake), dispatching on a plain pathname comparison (`normalizePath()`
  strips a trailing slash) — no framework router involved. Also
  `stlsCapabilitiesFragment()`, a direct port of the Python function.
- **`middleware.ts`** — `encryptedHandler(innerHandle, sessionCache, options)`:
  decrypts the inbound body, builds a synthetic `Request` pointing at the
  logical plain path (cosmetic only — `innerHandle` doesn't route on
  path), calls `innerHandle` directly, encrypts the response. `StlsMcpError`
  for status-coded application errors, same pattern as Python's.
- **`auth.ts`** — `wrapWithAuth(handler, { auth, apiKeyManager })`: a
  higher-order function wrapping any `(Request) => Promise<Response>`
  handler, reusing `ApiKeyManager`/`AuthConfig`/`RequestLike` already
  ported and verified in `stls-core` (Node). `toRequestLike()` adapts a
  Web-standard `Request` to the `RequestLike` interface
  (`header()`/`queryParam()`/`path`) in a few lines — no new design
  needed, the interface was already built framework-agnostic.
- **`transport.ts`** — client side, direct port of `stls_mcp_transport.py`:
  - `performClientHandshake(baseUrl, sessionKey, { clientId })` — standard
    handshake (base/arqit_py), verifies the server's proof with
    `verifyHandshakeProof()` (stls-core) before trusting the session.
  - `performPqcClientHandshake(baseUrl, { clientId })` — PQC handshake,
    generates X25519 + ML-KEM-768 keypairs via `KeyProviderClientPQC`
    (stls-core), derives the session key via `deriveSessionKeyClient()`,
    zeroes private keys in a `finally` (best-effort, same as Python).
  - `createStlsFetch(sessionId, transport, options)` — the `FetchLike`
    passed to `StreamableHTTPClientTransport`. Ported as a plain function
    (not a class implementing an abstract transport interface like
    Python's `StlsHttpxTransport`), because the SDK's own extension
    point is itself a plain function.
- **`http-adapter.ts`** — `toNodeRequestListener(handler)`: converts the
  portable Web-standard handler into a `node:http` `RequestListener`.
- **`tests/vault-server.ts` / `tests/vault-client.ts`** — the same "Deep
  Sky Vault" themed example as Python (5 tools, 2 resources — one
  templated, 2 prompts), same names/behavior, for direct cross-language
  comparison. Select the provider via `KEY_PROVIDER_NAME` using
  `stls-core`'s `KeySessionProviderFactory.getSessionProvider()`.
- **`tests/interop/plain-endpoint.smoke.ts`** — connects to `/mcp` with
  the **official, unmodified** `StreamableHTTPClientTransport` + `Client`,
  zero stls-mcp code on the client side: `initialize()`, full tool/
  resource/prompt discovery, and exercising each — proving the plain
  path is indistinguishable from a standard MCP server, the same design
  claim Python validates against a real Claude Desktop connection.

### Added (follow-up, same day)

- **`tests/run-interop-tests.sh`** — automates the full manual sequence
  documented in "Validated" below into one re-runnable script, exactly like
  `node/stls-core`'s own script: `[1/7]` plain-endpoint check, `[2/7]`
  Node↔Node same-language, `[3/7]`–`[6/7]` cross-language in both
  directions for both `base` and `pqc` (`SKIP_PQC=1` to skip), `[7/7]` real
  `arqit_py` peering (auto-detected via `ARQIT_PY_CLIENT_CONFIG`/
  `ARQIT_PY_SERVER_CONFIG`, like `stls-core`'s `AUTH_PG_DSN` pattern) —
  starts two separate sidecar processes itself, one per role, matching the
  validated two-process pattern. Added after the user explicitly pointed
  out this automation was missing: the cross-language checks above had only
  ever been run by hand across multiple terminals, never released as a
  script, despite that being what the original approved plan called for.
  Full run (all 7 steps, `arqit_py` auto-skipped without credentials
  exported) passes clean end-to-end.

  **Real bug found and fixed while building it**: the first draft's
  `stop_server()` used `kill "$CURRENT_SERVER_PID"` against the PID
  captured via `$!` right after backgrounding `npx tsx tests/vault-server.ts
  &`. That only kills the immediate `npx` wrapper process, not the real
  `node` process several levels down the tree (`npx` → `tsx`'s loader →
  `node`) that's actually bound to the port — confirmed with
  `ss -ltnp | grep 8765` showing a zombie `node` process still listening
  after "cleanup", and `ps -p <pid> -o cmd` showing its full cmdline
  contains `tsx/dist/loader.mjs tests/vault-server.ts`, i.e. the literal
  substring `"tsx tests/vault-server.ts"` is NOT contiguous in it (there's
  the loader path in between), so even a `pkill -f` on that literal substring
  silently fails to match. This caused real, observed corruption: step 2
  crashed with `EADDRINUSE` on its own server-start attempt but the test
  still printed "successful"-looking handshake output, because the Node
  client was actually talking to the still-alive zombie server left over
  from step 1 (wrong provider configuration, right-looking output) — a
  genuinely dangerous failure mode, since it looks like a pass. Fixed by
  switching `stop_server()`/`cleanup()` to `pkill -f "tests/vault-server.ts"`
  / `pkill -f "tests/vault_server.py"` — the literal script path, which
  *is* a contiguous trailing argument in every process in the tree (the
  `npx` wrapper, the `tsx` loader, and the final `node`/`python` process
  alike) — plus a real `socket.bind()`-based `wait_port_free()` check
  (not a `connect()`-based one) before the next step starts, mirroring the
  same lesson already learned on the Python side in
  `python/stls-core/tests/test_arqit_py_real_peering.py`'s
  `_wait_port_free()`. Re-ran the full suite after the fix: clean, no
  `EADDRINUSE`, no cross-contamination between steps.

### Added (CI, same day)

- **`.github/workflows/stls-mcp-node-interop.yml`** — runs
  `tests/run-interop-tests.sh` on every push/PR touching `node/stls-mcp/**`,
  `python/stls-mcp/**`, `node/stls-core/**` or `python/stls-core/**`
  (the latter two because stls-mcp is built directly on top of them).
  Mirrors `stls-core-node-interop.yml`'s structure (same liboqs build step,
  same pinned `liboqs-python==0.16.0.1`), but needs no Redis/Postgres
  service containers — every Python invocation in the interop script runs
  with `SESSION_CACHE_BACKEND=memory`/`KEY_STORE_BACKEND=memory`/
  `AUTH_ENABLED=false`, unlike stls-core's own suite. Installs `stls_core`
  (Python) and `stls_mcp` (Python) into one shared venv with plain `pip`
  (not `uv`): `stls_mcp`'s `pyproject.toml` declares `stls_core>=0.1.1` as
  a dependency resolved from a local path only via `[tool.uv.sources]`
  (uv-specific); under plain pip that requirement is satisfied by whatever
  stls_core build is already installed in the venv instead of hitting PyPI
  for a package never published there. Validated by simulating the exact
  install sequence locally in a throwaway venv (reusing the liboqs C
  library already built on this machine instead of rebuilding it) and
  running the full interop script against it end-to-end — all 7 steps
  passed, including both PQC cross-language steps.

### Validated

All of the following were run for real in this environment, not assumed
from code review:

- **Plain endpoint**: the official unmodified MCP client against `/mcp`
  — `initialize()`, discovery of all 5 tools/2 resources/2 prompts, and
  calling `list_stations`/`calculate_orbit`, reading `vault://manifest`,
  getting `fleet_summary` — all correct on the first run.
- **STLS encrypted path, same language**: Node client ↔ Node server over
  `/mcp-stls` — handshake, proof verification, all 5 tools/2 resources/2
  prompts exercised, correct results, first run.
- **Cross-language, both directions, both providers** — the real
  compatibility proof:
  - Node server + Python client (`base`): full session succeeded.
  - Python server + Node client (`base`): full session succeeded.
  - Node server + Python client (`pqc`, real `liboqs-python` ↔
    `@noble/post-quantum` KEM exchange): full session succeeded.
  - Python server + Node client (`pqc`): full session succeeded.
  - All four runs: identical tool outputs, correct decrypted resource
    JSON, correct prompt text — the same wire format already verified
    byte-compatible at the `stls-core` crypto layer now proven correct
    through the full MCP protocol stack (initialize, discovery, tool/
    resource/prompt calls), not just raw envelope encrypt/decrypt.
- **`arqit_py`, against the real Arqit cloud**: `vault-server.ts` +
  `vault-client.ts`, two separate sidecar processes, real bilocation key
  agreement through `KeySessionProviderFactory`, real handshake, full
  MCP session over `/mcp-stls` — passed, completing in ~15 seconds. Took
  three attempts to pin down, not because the underlying work ever
  failed: attempt 1's output was lost to a pipe across an abrupt
  `timeout` kill (the process doesn't exit on its own with `arqit_py` —
  see the fix below — so the external kill always fires); attempt 2 hit
  sidecar processes that had separately expired from their own `timeout`
  wrapper while attempt 1 was being investigated. Attempt 3, with direct
  file output and a patient wait, showed all the real work completing
  cleanly in well under the timeout, start to finish.
- `npm run build` (tsc, strict mode) clean throughout development.

### Not ported

- **`stls_mcp_secure_toolset.py`** (Google ADK integration) — no Node
  equivalent of ADK exists. Not a gap: LangChain.js/Vercel AI SDK already
  expose a native `fetch` override, so `createStlsFetch()` works with
  them directly, no adapter needed (mirrors the favorable situation
  Python already has with LangChain/Semantic Kernel).

### Known limitations

- No chunk-by-chunk encrypted SSE streaming on `/mcp-stls` (same as
  Python; not an issue with `enableJsonResponse: true`, the configuration
  this package targets).
- **`vault-client.ts` calls `process.exit(0)` after a successful run**
  — with `KEY_PROVIDER_NAME=arqit_py`, `KeySessionProviderFactory.getSessionProvider()`
  returns only the `KeySessionProvider`, not a handle to the underlying
  sidecar RPC connection, so there's no way to close it from the caller
  and the process never exits on its own (`base`/`pqc` open no such
  handle and exit cleanly). Fine for a one-shot demo script; a future
  API that also returns a `stop()`/`close()` handle would remove the
  need for this.

# Changelog

All notable changes to **stls-core (Node.js)** are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
Versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html),
and tracks the version of [`python/stls-core`](../../python/stls-core/CHANGELOG.md),
of which this package is the TypeScript port.

---

## [0.1.17] — 2026-12-13

Version-only bump, no `.ts` source changes from the async-blocking fix
itself — kept aligned with
[`python/stls-core` 0.1.17](../../python/stls-core/CHANGELOG.md)
(issue #115), which fixed `RedisSessionCache`'s synchronous-`redis-py`
blocking bug on the Python side only. `node/stls-core`'s own
`session.ts`/`session-redis.ts` have always been `async`-native
(`size()`/`has()`, never `__len__`/`__contains__`) — Node never had
this bug class to begin with; Python's fix now matches the naming this
package already used.

### Fixed
- **`SessionCache.has()` could say `true` for a session `get()` would
  already refuse to return** (found by external review, before this
  release ever went out — a different, real bug from the
  async-blocking one above, present since this method was first
  written): `InMemorySessionCache.has()` checked only `Map.has()`;
  `RedisSessionCache.has()` checked only `EXISTS` — neither applied
  the TTL/max-age expiry rules `get()` does. Both now replicate
  `get()`'s own expiry checks, non-mutating (no eviction, no TTL
  renewal) — pure reads, as a diagnostics-only method should be. No
  production call site is affected. Regression tests added for both
  backends (M17/R22, `tests/session.smoke.ts`).

---

## [0.1.16] — 2026-12-12

1:1 port of [`python/stls-core` 0.1.16](../../python/stls-core/CHANGELOG.md) (issues #99, #106, #100).

### Added
- `handshake-identity.ts` — long-term handshake identity (issue #99):
  hybrid Ed25519 + ML-DSA-65 (`@noble/curves` + `@noble/post-quantum`,
  same libraries `providers/pqc.ts` already uses for the KEM side)
  signature over the PQC handshake transcript, closing the active-MITM
  gap the ephemeral-session HMAC proof cannot close.
  `HandshakeIdentitySigner`/`HandshakeIdentityVerifier` interfaces,
  `StaticPinnedKeySigner`/`StaticPinnedKeyVerifier` (default
  static-pinned-key implementation), `buildHandshakeIdentityTranscript()`,
  `handshakeIdentityRequired()`. Verified cross-language interoperable
  with the Python side both directions (a signature produced by either
  implementation verifies correctly on the other).
- `PQCHandshakeRequest.supported_protocols` / negotiated
  `PQCHandshakeResponse.protocol` (issue #106): `performPqcHandshake()`
  negotiates the highest protocol version both sides declare, instead
  of a fixed `"1.0"`. `STLS_VERSION_2_0` / `SUPPORTED_PROTOCOL_VERSIONS`
  added to `constants.ts`.
- `anti-replay.ts` / `anti-replay-redis.ts` — anti-replay window for
  post-handshake traffic (issue #100): rejects an encrypted envelope
  whose IV has already been seen, within a bounded window, for the
  same session. Tracks the envelope's existing IV (no wire-format
  change) rather than a new sequence number, to avoid a cross-replica
  counter-coordination race. `InMemoryAntiReplayWindow` (LRU + TTL),
  `RedisAntiReplayWindow` (atomic `SET NX EX`), `AntiReplayWindowFactory`.
  Checked by `stls-mcp`'s `encryptedHandler()` AFTER `decryptJson()` has
  already confirmed the envelope is cryptographically authentic.
- `performPqcHandshake()`'s third parameter is now an options object
  (`{ direction?, identitySigner? }`) instead of a positional
  `direction` — the only real caller (`stls-mcp`'s handshake route) passed
  neither, so this is not a breaking change in practice.
- `verifyPqcHandshakeIdentity()` (`handshake-pqc.ts`) and
  `performPqcClientHandshake()`'s new `identityVerifier` option
  (`client-handshake.ts`) — client-side verification of #99's signature.
- 3 new smoke-test files: `handshake-identity.smoke.ts` (15 checks),
  `handshake-pqc-identity.smoke.ts` (6 checks, integration through the
  real `performPqcHandshake()`), `anti-replay.smoke.ts` (11 checks,
  memory + Redis, including a two-replica race test).
- Follow-up fix (GitHub review of #100): `InMemoryAntiReplayWindow`'s
  LRU cap (`STLS_ANTI_REPLAY_CACHE_MAX`) could silently evict an entry
  before its TTL expired under sustained load, shrinking the effective
  replay-protection window below `STLS_ANTI_REPLAY_WINDOW_SECONDS` with
  no signal to the operator. Now logs a throttled (one per 10s) warning
  when that happens, same fix made identically in Python and Java.

## [0.1.15] — 2026-12-12

1:1 port of [`python/stls-core` 0.1.15](../../python/stls-core/CHANGELOG.md) (issue #105).

### Added
- `RedisPendingChallengeCache` (`identity-challenge-cache-redis.ts`) —
  Redis-backed backend for the pending identity-presentation challenge
  store, for multi-replica server deployments: a challenge minted by
  one `stls-mcp` server replica is now visible to whichever replica
  handles the client's retry. `pop()` uses `GETDEL` (atomic
  read+remove); `issue()` sets a native Redis TTL; `restoreIfAbsent()`
  uses `SET` with `condition: "NX"` and restores only the REMAINING
  TTL window (computed from the original `mintedAt`, `Date.now()` —
  milliseconds, unchanged convention), not a fresh one. Optional
  encryption at rest via `STLS_CORE_ATREST_KEY` (issue #20).
- `PendingChallengeCacheBase` interface and `PendingChallengeCacheFactory`
  (env-var-driven backend selection, `IDENTITY_CHALLENGE_CACHE_BACKEND`
  — `memory` default | `redis`). `PendingChallengeCache` (in-memory) is
  unchanged and stays synchronous — only the new Redis backend is
  async; `PendingChallengeCacheBase`'s methods are typed
  `T | Promise<T>` so one `await`-ing caller (`checkIdentity()` in
  `stls-mcp`) works against either backend.
- New env vars (Redis backend only — unset, nothing changes):
  `IDENTITY_CHALLENGE_CACHE_BACKEND`, `IDENTITY_CHALLENGE_CACHE_REDIS_URL`,
  `IDENTITY_CHALLENGE_CACHE_REDIS_NAMESPACE`.

---

## [0.1.14] — 2026-12-11

Version-only bump for cross-language number alignment with
[`python/stls-core` 0.1.14](../../python/stls-core/CHANGELOG.md) — no
Node code changed. That release syncs the vendored Arqit SDK, which
Node only talks to via the Python sidecar, and fixes a stale Python
test; neither applies here.

---

## [0.1.13] — 2026-12-11

Mirrors [`python/stls-core` 0.1.13](../../python/stls-core/CHANGELOG.md).

### Added
- `PendingChallengeCache` (`identity-challenge-cache.ts`, re-exported
  from the package root) — bounded, atomic-pop pending identity-
  challenge store, factored out of `stls-mcp`'s `wrapWithAuth()`,
  which used to use a plain `Map<string, {challenge, mintedAt}>` for
  this (issue #103). Fixes the same two gaps as the Python port:
  TOCTOU race on challenge consumption (pop() is now the only read),
  and unbounded growth (LRU eviction once
  `STLS_IDENTITY_CHALLENGE_CACHE_MAX`, default 4096, pending entries
  are reached).

### Fixed (same day, found via external review of the above)
- `PendingChallengeCache.restoreIfAbsent()` didn't enforce the bound:
  only `issue()` evicted to stay under `maxSize`, so a burst of
  verifier-service errors restoring already-popped entries could push
  the cache to roughly double its configured maximum. Both insertion
  paths now share one `makeRoom()`, so the bound holds no matter
  which one grows the cache.
- `maxSize` (explicit or via `STLS_IDENTITY_CHALLENGE_CACHE_MAX`) is
  now validated at construction — throws instead of misbehaving later
  (a non-numeric env value used to become `NaN`, which compares false
  to `>=` forever, silently disabling the bound entirely).

---

## [0.1.12] — 2026-12-02

Mirrors [`python/stls-core` 0.1.12](../../python/stls-core/CHANGELOG.md).

### Fixed
- Same symptom as the Python side: `performClientHandshake()`/
  `performPqcClientHandshake()` — used for every key provider
  (base/arqit_py/pqc alike) — had no retry at all, so a target still
  cold-starting (e.g. a Cloud Run instance scaled to zero) failed the
  handshake outright on a thrown connection error or a 502/503/504,
  with no second attempt.

### Added
- New `http-retry.ts` (`requestWithRetry`, re-exported from `index.ts`),
  a straight port of `python/stls-core`'s `stls_core_http_retry.py` —
  same env vars, same transient-failure definition. Retries only a
  connection error or an HTTP 502/503/504; never a 4xx or any other 5xx.
  - `STLS_HTTP_RETRY_ATTEMPTS` (default 2) and
    `STLS_HTTP_RETRY_BACKOFF_SECONDS` (default 1.0, linear backoff)
    environment variables.
  - Wired into `performClientHandshake()`/`performPqcClientHandshake()`
    (`client-handshake.ts`).
  - Does not cover the Arqit sidecar RPC (a local Unix-socket call, not
    a cold-starting remote target) or, on the Python sidecar side, the
    vendored Arqit SDK's own synchronous HTTP calls during device
    authentication — same documented limitation as the Python side.

## [0.1.11] — 2026-11-22

Mirrors [`python/stls-core` 0.1.11](../../python/stls-core/CHANGELOG.md)
— no `.ts` source changes beyond exporting `AtRestCipher` from this
package's own public entry point (`index.ts`): it already existed
(`atrest.ts`, issue #20) and was already used internally by
`session-redis.ts`, but wasn't importable by sibling packages, same
gap the Python side just fixed. Needed for a future Node port of
`stls-identity`'s own at-rest keystore encryption (issue #47/#49).
Also corrects `STLS_CORE_NODE_VERSION`, which had drifted from
`package.json`'s actual version since 0.1.8.

## [0.1.10] — 2026-11-19

Mirrors [`python/stls-core` 0.1.10](../../python/stls-core/CHANGELOG.md)
(issue #38) — no `.ts` source changes in this release. The new
`ARQIT_PY_DEVICE_ROLE=consumer` mode and the device-level owner lock
both live inside `KeySessionProviderFactory.get_session_provider()`
and `KeyProviderClientArqitPy`/`KeyProviderServerArqitPy.start()` on
the Python side, which is exactly what the Python sidecar process
(`python/stls-core/sidecar/arqit_sidecar.py`) runs under the hood for
every `provider_name="arqit_py"` session — `arqit-sidecar.ts`'s "start"
RPC calls straight into that same code, so both land here for free.

Version bumped in lockstep with `python/stls-core`, per this file's
own versioning note, and because operators launching a sidecar process
in consumer mode need `python/stls-core` >= 0.1.10 regardless of which
`node/stls-core` they're on.

### Added

- Documented `ARQIT_PY_DEVICE_ROLE` and `ARQIT_PY_OWNER_LOCK_TTL` in
  the README's sidecar environment-variable reference — set on the
  Python sidecar process itself (same as `KEY_PROVIDER_NAME`), not
  read by any `.ts` code.
- **`tests/interop/provider-factory-arqit-consumer-real.live.ts`**:
  confirms the claim above empirically, not just by reading the code —
  a real Python sidecar process in consumer mode, connected to from
  Node via `KeySessionProviderFactory.getSessionProvider()`, resolving
  a kid a real CLIENT already negotiated against a real device-agent.
  Confirmed: byte-identical key, and the sidecar's own log shows no
  `uk.arqit.device.*` usage at all in this mode.

## [0.1.9] — 2026-11-17

Widens the STLS handshake proof (issue #36), mirroring
[`python/stls-core` 0.1.9](../../python/stls-core/CHANGELOG.md).
Previously `HMAC-SHA256(session_key, nonce)` only, which left
`session_id`, `kid`, `protocol` and the response's own declared
algorithm fields unauthenticated. Applies identically to the standard
and PQC handshake flows. Breaking wire change: client and server must
upgrade together.

### Security

- **Handshake proof now binds `session_id`, `kid`, `protocol` and the
  declared algorithm fields, not just the nonce.** Computed via the new
  `computeHandshakeProof()` (`crypto.ts`), shared verbatim by
  `handshake.ts` and `handshake-pqc.ts`, on both the server and client
  side.
- **Dedicated proof key**: `hkdfExpand(sessionKey, HKDF_INFO_PROOF, 32)`
  — a new domain separator (`stls-proof-sha256`) — never the raw
  `sessionKey` directly.

### Added

- **`HKDF_INFO_PROOF`** constant (`constants.ts`).
- **`computeHandshakeProof()`** (`crypto.ts`) — HMAC-SHA256, keyed by
  the dedicated proof key, over a length-prefixed, self-delimiting
  concatenation of
  `sessionId‖kid‖protocol‖encryption‖hmac‖keyDerivation‖nonce` (same
  technique as `buildAad()`). Verified byte-identical to the Python
  counterpart for the same inputs.
- **`tests/handshake.smoke.ts`** — no dedicated unit test previously
  existed for `handshake.ts`/`handshake-pqc.ts`.

### Changed

- `HandshakeResponse`/`PQCHandshakeResponse` are now built with
  `proof: ""` first, then the proof is computed over the response's own
  fields.

---

## [0.1.8] — 2026-11-13

Encrypts the Redis-backed session cache at rest and stops persisting
raw key material in it (issue #20), mirroring
[`python/stls-core` 0.1.8](../../python/stls-core/CHANGELOG.md). The
`RedisArqitKeyStore` half of issue #20 is Python-only — Node has no
Arqit keystore of its own, it always proxies Arqit through the Python
sidecar. Both changes here are opt-in / additive — no behavior change
for existing deployments that don't set the new env var.

### Added

- **`StlsTransport.deriveKeys()` / `StlsTransport.fromDerivedKeys()`**
  — expose the HKDF key derivation the constructor already did
  internally, so a caller can derive the AES/HMAC keys once, discard
  the raw session key, and reconstruct the transport later from the
  derived keys alone. Purely additive — the constructor's first
  parameter now also accepts a `DerivedKeys` object in place of the
  raw key `Buffer`, but every existing call site (which passes a
  `Buffer`) is unaffected.
- **`atrest.ts` / `AtRestCipher`** — a small AES-256-GCM
  envelope-encryption helper (HKDF-derives its working key from a
  locally-held wrapping key, domain-separated by a label; reuses the
  same expand-only HKDF `crypto.ts` already used, for byte-compatibility
  with the Python port), used to seal a value before `SET` and open it
  after `GET`, independent of Redis's own at-rest settings.
- **`STLS_CORE_ATREST_KEY`** environment variable — base64-encoded
  32-byte wrapping key (KEK). Unset (default): `RedisSessionCache`
  falls back to storing its payload in the clear, as before this
  existed — a warning is logged once at `connect()`. Set: the payload
  is additionally AES-256-GCM-sealed. Same variable name and KEK as the
  Python side, so one KEK configured identically on both sides keeps
  them interoperable on a shared Redis — verified in
  `tests/interop/redis-step1-node-put.ts` /
  `python_redis_step2_read_and_put.py` / `redis-step3-node-get.ts` with
  the KEK set, new `[5b/11]` step in `run-interop-tests.sh`.
- **`tests/atrest.smoke.ts`** (`npm run test:atrest-smoke`) — unit
  coverage for `AtRestCipher`, mirroring
  `python/stls-core/tests/test_stls_core_atrest.py`.

### Changed

- **`RedisSessionCache`** no longer stores the raw session key at all,
  with or without a KEK: `put()` now derives the AES/HMAC keys via
  `StlsTransport.deriveKeys()` and persists only those; `get()`
  reconstructs via `StlsTransport.fromDerivedKeys()`. Redis JSON schema
  changed accordingly (`session_key` field replaced by
  `enc_aes_key`/`dec_aes_key`/`enc_hmac_key`/`dec_hmac_key`) — old
  entries already in Redis simply age out via their existing TTL, no
  migration step needed.

### Rollout & known limitations

- **Mixed-version rollout**: during a multi-replica rolling deploy, an
  old-code replica reading a new-code replica's entry (or vice versa)
  hits a missing/unexpected field, caught by the existing
  deserialization error handling in `get()`, and is treated as a cache
  miss — same fail-safe path already used for TTL/max-age expiry and
  corrupted entries. No crash; the affected session just re-handshakes.
- **No KEK rotation/versioning**: `STLS_CORE_ATREST_KEY` is a single
  static key — rotating it makes every existing Redis entry fail
  `open()` (caught, same fail-safe cache-miss path as above) until it
  ages out via TTL. There is no key-ID/versioning scheme to decrypt
  under the old KEK while encrypting under the new one.

---

## [0.1.7] — 2026-11-13

Adds the server-authoritative absolute key-rotation check to the
`SessionCache` backends (issue #6, first increment: the shared
server-side check only — client-side retry for node/stls-mcp and the
proactive SSE/`arqit_py` scheduler piece are separate, later
increments), mirroring
[`python/stls-core` 0.1.7](../../python/stls-core/CHANGELOG.md).
Additive — no existing caller needed to change; disabled by default.

### Added

- **`SESSION_KEY_MAX_AGE_SECONDS`** environment variable (also
  `InMemorySessionCache`'s `maxAgeSeconds` constructor option and
  `RedisSessionCache.connect()`'s `maxAgeSeconds` option), both
  backends. Unset or `<=0` (default): no behavior change — only the
  existing idle TTL applies. `>0`: `get()` also expires a session once
  its AGE since creation (not since last access) exceeds this value,
  on top of, not instead of, the idle TTL. Server-side only, never
  client-settable.
  - `InMemorySessionCache`: `createdAtMs` (new) is tracked per entry,
    set once at first insertion and never refreshed by `get()`/an
    update `put()` — unlike the sliding `lastAccessMs`.
  - `RedisSessionCache`: reuses the `created_at` field already written
    into every session's JSON payload (previously serialized but never
    read back). Because every instance in a multi-replica deployment
    reads the same shared Redis record, the expiry decision is
    consistent across instances with no new coordination — see the new
    `tests/session.smoke.ts` (R18) for a dedicated two-instance check.
  - Both backends: an expired-by-max-age session is deleted immediately
    and treated exactly like "not found" — the same path already used
    for idle-TTL expiry.
- **`tests/session.smoke.ts`** (`npm run test:session-smoke`) —
  previously no Node unit coverage existed for `session.ts`/
  `session-redis.ts` at all; this adds coverage for the new max-age
  behavior specifically (mirrors the Python suite's M13-M16/R15-R18).
  The Redis cases need a real Redis (`TEST_REDIS_URL`, default
  `redis://localhost:6399`), same convention as the existing
  `tests/interop/redis-step*.ts` scripts.

### Known gap carried forward unchanged

- Client-side retry-on-expiry has no Node equivalent today (`node/stls-mcp`'s
  `transport.ts` has no retry on session expiry at all, and
  `node/stls-a2a` doesn't exist as a package) — next increment of issue
  #6, not part of this one.

## [0.1.6] — 2026-11-12

Hardens `StlsTransport` (issues #10, #12) and extends its correctness
test coverage (#11), mirroring
[`python/stls-core` 0.1.6](../../python/stls-core/CHANGELOG.md).
Additive — no existing caller (node/stls-mcp, or stls-core's own
session/handshake code) needed to change.

### Added

- **`new StlsTransport(sessionKey, sessionId, direction?: "c2s" | "s2c")`**
  — optional 3rd constructor argument deriving four independent keys
  (AES+HMAC per direction), instead of the single shared key pair.
  The two peers of a session agree on their direction out of band.
  Default (`direction` omitted) is unchanged: one shared key pair for
  both directions. Intended for the upcoming NaaS federation PoC;
  not needed by node/stls-mcp's existing MCP request/response flow.
- **`tests/crypto.smoke.ts`** (`npm run test:crypto-smoke`) — unit-level
  coverage for `StlsTransport`/`StlsEnvelope`, previously nonexistent
  on the Node side (only the cross-language interop smoke test
  existed). Mirrors `python/stls-core`'s test suite case-for-case.

### Changed

- `encrypt()`/`decrypt()` now bind `version` and `session_id` into the
  envelope's integrity (AES-GCM AAD + the outer HMAC's input), same
  change and same wire-format consequence as the Python side — see
  its changelog entry above for the detail. `tag`/`mac` change even
  in the default mode; `ciphertext` doesn't.

## [0.1.5] — 2026-11-12

Restricts the package's public API surface (issue #5): nothing exported
from `stls-core` hands back raw session-key bytes anymore.

### Added

- **`getTransport()`** (`providers/session-establish.ts`) — the public
  replacement for the old "`KeySessionResolver.resolve()` then feed
  `kdata` into `performClientHandshake()`" two-step dance. Resolves the
  session key (or, for `pqc`, runs the KEM handshake) AND performs the
  handshake in one call, returning `{ sessionId, kid, transport }` —
  the raw key never leaves the function. One call handles every
  provider (`base`/`pqc`/`arqit_py`) uniformly.
- **`performClientHandshake()`/`performPqcClientHandshake()`** moved
  here from `node/stls-mcp`'s `transport.ts` (generic STLS-protocol
  handshake, no MCP-specific knowledge) — `getTransport()` is built on
  them. `node/stls-mcp` now re-exports both unchanged; its own public
  API is unaffected.
- **`KeySessionProviderPQC.deriveSessionKey()`/`destroyPrivateKeyMaterial()`**
  (`providers/pqc.ts`) — the ephemeral X25519/ML-KEM-768 KEM private key
  bytes, previously `public` fields read directly by the client
  handshake code, are now `private`; these two methods are the only way
  to use them from outside the class.

### Removed

- **`KeySessionResolver`** is no longer exported from the package
  (`providers/index.ts`/`index.ts`) — `resolve()` handed back raw key
  material, exactly what this issue closes off. The class itself is
  unchanged and still used internally, by `getTransport()`.

---

## [0.1.4] — 2026-11-11

Node-side counterpart of `python/stls-core` 0.1.4's Arqit sidecar
security hardening (issues #17/#18) — tracks that version.

### Added

- **`ArqitSidecarOptions.token`** (`providers/arqit-sidecar.ts`) —
  required shared secret (falls back to env `ARQIT_SIDECAR_TOKEN`),
  sent via a new `authenticate` RPC call before `start`, matching the
  sidecar's new mandatory local-socket authentication.
- **`KeySessionProviderFactory`** resolves the token the same
  role-aware way it already resolves the socket path
  (`ARQIT_SIDECAR_TOKEN_SERVER`/`ARQIT_SIDECAR_TOKEN_CLIENT`, falling
  back to the flat `ARQIT_SIDECAR_TOKEN`) — existing callers through
  `KeySessionResolver`/the factory (samples, live tests) need no code
  changes, only the matching env var.

### Fixed

- `KeyProviderClientArqitSidecar.stop()`/`KeyProviderServerArqitSidecar.stop()`
  now close the underlying socket in a `finally`, even if the `stop`
  RPC call itself rejects — previously a rejection there (now possible
  if a connection never successfully authenticated) left the socket
  open, keeping the Node process alive indefinitely.

---

## [0.1.3] — 2026-11-10

Packaging-only release: no functional changes. Version bump to align
with [`python/stls-core`](../../python/stls-core/CHANGELOG.md) 0.1.3 and
to enable the first publish to npm.

---

## [0.1.2] — 2026-10-18

### Added (follow-up, 2026-10-23)

- **`KeySessionResolver`** (`providers/session-resolver.ts`) — the
  TypeScript twin of `python/stls_core/providers/stls_core_providers_session_resolver.py`'s
  `KeySessionResolver`: generic resolution of `{kid, kdata}` for an
  arbitrary caller-defined `targetKey`, with a per-`targetKey` async
  lock and an optional `targetConfigs={targetKey: configPath}` map for
  `arqit_py` (falls back to the sidecar's own env var when a target
  has no entry). Validated end-to-end against the real Arqit cloud —
  one sidecar process resolving two different, already-provisioned
  device identities via `configPath` (see
  `tests/interop/key-session-resolver-multi-config.live.ts`).
- **`configPath` propagated through the Arqit sidecar RPC** —
  `ArqitSidecarOptions.configPath` and `GetSessionProviderOptions.configPath`
  (`providers/arqit-sidecar.ts`, `providers/factory.ts`), sent as
  `config_path` in the `"start"` RPC payload and read by
  `arqit_sidecar.py`'s `_start()` on the Python side (see
  `python/stls-core/CHANGELOG.md`). Previously neither side of this RPC
  carried any config override at all — every connection to a given
  sidecar process was limited to whatever `ARQIT_PY_CLIENT_CONFIG`/
  `ARQIT_PY_SERVER_CONFIG` that process's own environment pointed at.

### Fixed (follow-up, 2026-10-23, continued — concurrent `arqit_py` sessions)

Confirmed the Python-side `DeviceMetadata` singleton race (see
`python/stls-core/CHANGELOG.md`) was real, and reproducible through the
Node sidecar path specifically — the Python fix (process-wide
`_ARQIT_PY_START_LOCK`) required no Node-side change, since the
sidecar is a Python process under the hood. Once that fix stopped
concurrent sessions from deadlocking, a second bug surfaced: Node had
the **exact same** FIFO-handshake-resolution gap Python did, not
independently fixed — `HandshakeRequest` carried no kid, and the
sidecar RPC's `get_session_key_identifier` method never passed one
through even after the Python-side `getSessionKeyIdentifier()` gained
support for a hint. Fixed, mirroring the Python shape exactly:

- `providers/base.ts`: `KeySessionProvider.getSessionKeyIdentifier(hintKid?: string)` —
  `KeySessionProviderBase` accepts and ignores it (single fixed key,
  nothing to disambiguate).
- `providers/pqc.ts`: same, ignored (separate handshake flow, doesn't
  use this).
- `providers/arqit-sidecar.ts`: `ArqitSidecarKeySessionProvider.getSessionKeyIdentifier(hintKid?)`
  forwards `{kid: hintKid}` over the RPC call when given.
- `handshake.ts`: `HandshakeRequest.kid?: string` added;
  `generateHandshakeRequest(clientId, kid?)`; `performHandshake()`
  passes `request.kid` through as the hint.
- `python/stls-core/sidecar/arqit_sidecar.py`'s
  `get_session_key_identifier` RPC handler now reads an optional `kid`
  from `params` and passes it as `hint_kid` to the real provider.

Confirmed fixed: re-ran `samples/client/12_client_mcp_ms/client_multi_session.ts`
with genuinely concurrent sessions (same devices as the original
failure) — 3/3 then 6/6 clean passes, 0 errors, matching the
Python-side result exactly. Regression-checked against
`test:provider-factory-smoke`, `test:arqit-sidecar-smoke` and
`test:arqit-sidecar-guard-smoke` (`base`/`pqc` and the sidecar RPC
mechanics) — all pass unchanged.

### Added (follow-up, 2026-10-19)

- **`.env.example`** — this package had none; added, documenting every
  environment variable actually read by `src/` and `tests/` (Key
  Provider, Arqit sidecar, Session Cache, Auth, Redis/PostgreSQL,
  live/interop test-script variables), mirroring
  [`python/stls-core/.env.example`](../../python/stls-core/.env.example)
  where the variable is shared, and documenting Node-specific ones
  (`ARQIT_SIDECAR_SOCKET*`, `TEST_REDIS_URL`, `ARQIT_N_CLIENTS`) where
  it isn't.

### Fixed — CI: Arqit sidecar step always failed, for a structural reason that can't be fixed in CI

First real run of `.github/workflows/stls-core-node-interop.yml` against
this repo (`stls-ai`) failed step `[9/11]`
(`tests/interop/arqit-sidecar-guard.smoke.ts`) with an assertion
mismatch: the sidecar rejected the `arqit_py` role request with
`ImportError: ... richiede i wheel Arqit SKA-Platform™` (the wheels
aren't installed) instead of the `ARQIT_PY_SERVER_CONFIG non impostato`
error the test expects — it exercises the *config-missing* path, which
assumes the wheels ARE present and only the config path is missing.

This isn't fixable by installing the wheels in CI: `arqit_wheels/` holds
proprietary, non-redistributable SKA-Platform™ packages (see
`.gitignore` and `python/stls-core/pyproject.toml`'s `[arqit_py]`
extra) — they're deliberately never shipped anywhere, CI included.
`.github/workflows/stls-core-node-interop.yml` now sets
`SKIP_ARQIT_SIDECAR: "1"`, so step `[9/11]` (and the already
config-gated `[10/11]`/`[11/11]`) are skipped in CI. Arqit sidecar/real
peering coverage stays local-only, run manually with the wheels
installed (`uv pip install -e ".[arqit_py]" --find-links
arqit_wheels/...`, see `python/stls-core/README.md`); CI keeps
verifying Node↔Python interoperability through the `base` and PQC
(X25519 + ML-KEM-768) providers, which need no proprietary dependency.

### Added — `KeySessionProviderFactory`/`KeyProviderFactory` (`providers/factory.ts`)

A real gap, found while porting `stls-mcp` (Node): unlike Python, which
reads `KEY_PROVIDER_NAME` through a factory, this package had every
consumer (every existing test included) instantiate the concrete
provider class directly — no env-var-driven selection existed at all.
`stls-mcp`'s example scripts had grown a local, ad-hoc helper to work
around it; closing the gap here instead, so future Node consumers don't
need to reinvent it.

- **`KeyProviderFactory.getProvider(name)`** — `"base"` | `"pqc"`.
  `"arqit_py"` deliberately throws here with a pointer to
  `KeySessionProviderFactory`, since selecting it also requires knowing
  which of the two role-specific sidecar sockets to use — not a concern
  of this lower-level, role-agnostic factory.
- **`KeySessionProviderFactory.getSessionProvider({ sessionType, name?, host?, port?, socketPath? })`**
  — creates, starts, and returns a ready `KeySessionProvider` in one call.
  For `"arqit_py"`, resolves `ARQIT_SIDECAR_SOCKET_SERVER` or
  `ARQIT_SIDECAR_SOCKET_CLIENT` depending on `sessionType` — deliberately
  NOT the single role-agnostic `ARQIT_SIDECAR_SOCKET` that
  `KeyProviderArqitSidecar` itself falls back to, because that fallback
  would let SERVER and CLIENT silently resolve to the same sidecar
  process, the one scenario already proven to fail against the real
  Arqit cloud (`DevicePolicyStore` singleton / `401`, see
  `ARQIT_PEERING_NOTES.md`).
- **Simpler than Python's factory by construction, not just by omission**:
  Python's `get_session_provider()` resolves a possibly-async `start()`
  with its own `asyncio.run()`, which only works from synchronous
  top-level code — a real, documented pitfall there (calling it from
  inside a running event loop raises). Node's version is just an `async
  function` that `await`s `start()` directly (awaiting a non-Promise
  value is a no-op), so it has no such restriction.
- **Not ported as a singleton-instance class** (Python's
  `KeyProviderFactory()`/`KeySessionProviderFactory()` pattern) — plain
  static methods instead, matching the Node-idiomatic convention this
  package already established with `SessionCacheFactory.build()`, since
  none of these factories hold per-instance state.
- **`tests/interop/provider-factory.smoke.ts`** — verifies the error
  paths (missing provider name, `arqit_py` without a role-specific
  socket, `getProvider('arqit_py')`'s redirect message) and, for real,
  that a factory-built `"base"` provider completes an actual handshake
  end to end. The `arqit_py` role-aware socket resolution was also
  verified against two real (locally-spawned) sidecar processes — each
  request reached the correct process via the correct env var — without
  needing real Arqit credentials for that specific check. Wired into
  `run-interop-tests.sh` as step `[2/11]`.
- **`node/stls-mcp`'s `vault-server.ts`/`vault-client.ts`** refactored to
  use this factory instead of their local ad-hoc helper, closing the gap
  at its actual source rather than leaving the workaround in place.
- **`tests/interop/provider-factory-arqit-real.live.ts`** — the
  wiring-only `arqit_py` checks above intentionally stop short of a real
  negotiation. This one goes all the way: builds both roles through
  `KeySessionProviderFactory.getSessionProvider({name: "arqit_py"})`
  against two real sidecar processes with a real, already-provisioned
  Arqit device pair, then runs a real handshake and a real AES-256-GCM
  round trip — passed on the first run. Wired into `run-interop-tests.sh`
  as step `[11/11]`, using its own pair of sidecar sockets (distinct from
  step `[10/11]`'s, since each sidecar process can only complete its
  SERVER-role `start` once — see the "Fixed" entry below).
- **`node/stls-mcp`'s `vault-server.ts`/`vault-client.ts`, run with
  `KEY_PROVIDER_NAME=arqit_py`** — also verified against the real Arqit
  cloud end to end (real key agreement through the factory, real STLS
  handshake, full MCP session: all 5 tools/2 resources/2 prompts over
  `/mcp-stls`), not just `base`/`pqc`. Took two attempts to confirm: the
  first appeared to hang and the second failed with a stale-socket
  error, both of which turned out to be artifacts of the investigation
  itself (output lost to a pipe across an abrupt kill; sidecar processes
  that had separately timed out), not the test failing — the third,
  cleanly captured run showed the real work completing in ~15 seconds
  with no error at any point. Surfaced one real, if minor, loose end:
  with `arqit_py`, `KeySessionProviderFactory.getSessionProvider()`
  returns only the `KeySessionProvider`, not a handle to the underlying
  sidecar RPC connection — so there's no way for the caller to close it,
  and the process never exits on its own (unlike `base`/`pqc`, which
  open no such handle). `vault-client.ts` now calls `process.exit(0)`
  after a successful run, same as a one-shot CLI script would.

### Fixed — Arqit sidecar now verified against real Arqit peering (and a same-process pitfall fixed with it)

`providers/arqit-sidecar.ts` had only ever been tested with
`provider_name=base` (RPC mechanics, deterministic fixed key) — real
Arqit SKA-Platform™ peering through the sidecar was unverified.

Closing that gap surfaced a real pitfall first, investigated and fixed
on the Python side (full write-up in
[`python/stls-core/sidecar/ARQIT_PEERING_NOTES.md`](../../python/stls-core/sidecar/ARQIT_PEERING_NOTES.md)):
a SERVER and a CLIENT session for the same Arqit device pair must
never live in the same OS process — doing so makes the real bilocation
key exchange fail with a genuine `401 NotAuthorizedException` from
Arqit's own backend. The original `arqit-sidecar.smoke.ts` structurally
allowed exactly that (one sidecar process serving both an RPC "SERVER"
and "CLIENT" session) — harmless with `provider_name=base`'s static
key, but it would have hit the real `401` the moment anyone pointed it
at real `arqit_py`.

- **`python/stls-core/sidecar/arqit_sidecar.py`** — added a
  process-level guard (`_active_arqit_py_role` in
  `SidecarSession._start()`): for `provider_name=arqit_py`, a second
  connection requesting a different role than one already served by
  this process is rejected immediately with an explicit `RpcError`
  (code `-32000`), instead of being left to fail mysteriously 30+
  seconds later against the real cloud. Does not affect `base`/`pqc` —
  the guard only applies to `arqit_py`.
- **`tests/interop/arqit-sidecar-guard.smoke.ts`** — verifies the guard
  through the real `KeyProviderServerArqitSidecar`/
  `KeyProviderClientArqitSidecar` classes, not a raw socket script. No
  real Arqit credentials needed (the guard fires before any config or
  network access), so this runs in CI like the other `*.smoke.ts` files.
- **`tests/interop/arqit-sidecar-real.live.ts`** — the correct pattern,
  validated against the real cloud: two separate sidecar processes
  (one per role), a real bilocation key agreement, a real STLS
  handshake (`performHandshake()`/`verifyHandshakeProof()` — proving
  the two independently-obtained keys are byte-identical, not just
  "both present"), and a real AES-256-GCM + HMAC-SHA256 encrypt/decrypt
  round trip. Covers both a single client and `ARQIT_N_CLIENTS`
  sequential clients against one long-running SERVER session (the real
  production shape — a long-lived server, many handshakes over its
  lifetime), asserting every `kid`/`session_id` comes out distinct.
  Follows the same opt-in `*.live.ts` convention as the Postgres live
  tests: throws immediately if `ARQIT_SIDECAR_SOCKET_SERVER`/
  `ARQIT_SIDECAR_SOCKET_CLIENT` aren't set, no automatic skip.
- **`tests/run-interop-tests.sh`** — renumbered from 8 to 9 steps;
  step `[8/9]` now also runs the guard smoke test, and a new step
  `[9/9]` runs the real-peering test automatically whenever
  `ARQIT_PY_CLIENT_CONFIG`/`ARQIT_PY_SERVER_CONFIG` are set (same
  auto-detected opt-in convention as `AUTH_PG_DSN`), starting two
  separate sidecar processes for it.
- **`README.md`** — porting-status table upgraded from ⚠️ to ✅ for the
  Arqit provider; the Usage section now shows the two-separate-processes
  pattern instead of one shared socket.

**Minor related finding, not blocking**: a sidecar process can safely
serve the SERVER role's `start` exactly once, ever — `SidecarSession`'s
`"stop"` handler only drops the Python reference (`self.provider = None`),
it never calls the real provider's own `.stop()`, so the Arqit SDK's
`DevicePolicyStore` (a process-wide singleton) stays instantiated and a
second `start` in the same process fails with
`DevicePolicyStore is a singleton and has already been instantiated` —
discovered by accidentally reusing a sidecar process across two
separate test invocations, not by the validated pattern itself (one
`start()` per sidecar process, reused across N handshakes). Documented
in `ARQIT_PEERING_NOTES.md`; not fixed, since nothing in this package
currently needs to restart a role within one long-lived sidecar process.

### Fixed — PQC handshake orchestration had never actually been tested end-to-end

`tests/interop/pqc-step1/2-*.ts` only ever exercised the raw ML-KEM/X25519
primitives directly (`mlkemEncap`, `x25519Exchange`, `deriveHybridKey`).
`performPqcHandshake()`, `generatePqcHandshakeRequest()`,
`deriveSessionKeyClient()` and `verifyPqcHandshakeProof()` — the actual
wire-format request/response objects a real STLS server/client would
exchange — had never been called at all, cross-language or otherwise.

- **`tests/interop/pqc-handshake-step1-node-request.ts`** — Node, acting
  as a real `KeyProviderClientPQC`, builds a `PQCHandshakeRequest` via
  `generatePqcHandshakeRequest()`.
- **`tests/interop/python_pqc_handshake_step2_server.py`** — Python runs
  the real `perform_pqc_handshake()` against a real
  `InMemorySessionCache`, encrypts a message with the resulting
  transport, then **stays alive and polls** for Node's envelope so it
  can decrypt it with the same transport instance — deliberately
  avoiding any attempt to serialize/reconstruct the session key across
  a process boundary, since the cache never exposes raw key material
  by design (an earlier draft of this test tried to reconstruct the
  transport from `_aes_key`/`_hmac_key` in a second process; that's not
  how HKDF or the cache work, and was dropped before it shipped).
- **`tests/interop/pqc-handshake-step3-node-verify.ts`** — Node derives
  the session key via `deriveSessionKeyClient()`, confirms
  `verifyPqcHandshakeProof()` succeeds, decrypts Python's envelope, and
  encrypts its own for Python to decrypt back.
- Wired into `tests/run-interop-tests.sh` as step `[3b/8]`, right after
  the existing raw-primitive PQC step.

### Fixed — CI failed on first real run: `liboqs-python==0.15.0` no longer on PyPI

The first actual GitHub Actions run of
`.github/workflows/stls-core-node-interop.yml` (pushed on branch
`stls-core-node-port`) failed immediately in the "Install stls-core
(Python)" step:

```
ERROR: Could not find a version that satisfies the requirement liboqs-python==0.15.0 (from versions: 0.16.0, 0.16.0.1)
ERROR: No matching distribution found for liboqs-python==0.15.0
```

This is exactly the constraint already documented in
`python/stls-core/README.md` ("PyPI ospita solo le versioni più
recenti"): the 0.15.0 wheel used in local development had since been
removed from the index, leaving only `0.16.0`/`0.16.0.1`. Fixed by
bumping the pin to `liboqs-python==0.16.0.1` and building the matching
`liboqs` C library at git tag `0.16.0` (the Python patch release
`.1` has no corresponding separate C library tag).

This combination was verified before pushing the fix — not just
assumed from the version bump — by building `liboqs` 0.16.0 into an
isolated prefix (so the working 0.15.0 install already on the
development machine was left untouched), installing
`liboqs-python==0.16.0.1` into a throwaway venv against it, and running
the full Node↔Python PQC interop test
(`tests/interop/pqc-step1-node-keygen.ts` →
`python_pqc_server_step.py` → `tests/interop/pqc-step2-node-verify.ts`):
Node and Python derived the same hybrid session_key.

The underlying lesson, consistent with the warning already in
`python/stls-core/README.md`: pinning `liboqs-python` without also
pinning (and periodically re-verifying) a matching `liboqs` C library
tag is not reproducible — PyPI's index for this package is a moving
target, keeping only the latest release(s) available.

### Fixed — BackgroundRefresher's distributed lock is now actually verified

Asked "what's left to verify?" after the PostgresLoader fix below, the
honest answer included: `ApiKeyManager.start()`/`stop()` had been
exercised repeatedly, but always inside short-lived tests where the
`BackgroundRefresher`'s refresh interval (default 300s) never actually
elapsed — so the scheduled `doRefresh()`, and the
`RedisKeyCache.tryAcquireLock()`/`releaseLock()` distributed-lock
primitives it calls, had never really run.

- **`tests/background-refresher.live.ts`** — two parts:
  1. Tests `tryAcquireLock()`/`releaseLock()` directly against a real
     Redis with two distinct simulated node ids: the second `SET NX`
     fails while the first node holds the lock; `releaseLock()` from a
     non-holder is a no-op (the Lua check-and-delete script only
     deletes if the stored value still matches the caller's node id);
     the real holder's `releaseLock()` frees it for the next acquirer.
  2. Runs a real `BackgroundRefresher` with a 1-second interval against
     a fake `ApiKeyLoader` with a call counter, waits for the interval
     to actually elapse, and confirms `loadAll()` was called, the
     record landed in Redis via `bulkReload()`, and the lock was
     released afterwards.
- Added as step [6/8] in `tests/run-interop-tests.sh` (unconditional —
  only needs the same Redis the auth and session-cache steps already
  use).

### Fixed — PostgresLoader is now actually verified

The user provided a real `AUTH_PG_DSN` (via `node/stls-core/.env`)
pointing at an existing PostgreSQL instance whose `sf_api_keys` table
already matched the documented schema exactly (shared with other
consumers of the same database, 13 pre-existing rows). This closed the
one real gap left in the port:

- **`tests/postgres-loader.live.ts`** — exercises `PostgresLoader.loadAll()`/
  `loadOne()` against a real row: `TEXT[]` → `string[]`, `JSONB` →
  object, `TIMESTAMPTZ` → `Date` all convert correctly; prefix-based
  `allowsEndpoint()` and `isExpired()` behave correctly on real data;
  revoked rows are filtered out by `loadAll()`.
- **`tests/apikeymanager-postgres.live.ts`** — exercises the full
  `PostgresLoader -> RedisKeyCache -> ApiKeyManager` chain: the
  `BackgroundRefresher`'s initial bulk load reads from the real
  Postgres row, `validate()` returns `OK`/`SCOPE_DENIED` correctly based
  on it, `health()` reports `loader=PostgresLoader`.
- Both tests are **self-contained**: they create the table if missing
  (`tests/postgres-schema.sql`, `CREATE TABLE IF NOT EXISTS`, extracted
  as the single source of truth for the schema), insert their own
  fixture row, and remove it in a `finally` block — safe to run
  repeatedly against a shared, pre-populated database. Verified by
  checking the row count before and after (13 → 14 during the test → 13
  again after cleanup).
- **`tests/run-interop-tests.sh`** — added step [6/7]: runs the two live
  Postgres tests automatically whenever `AUTH_PG_DSN` is set in the
  environment (auto-detected, no new `SKIP_*` flag needed to opt in).
- **`.github/workflows/stls-core-node-interop.yml`** — added a
  disposable `postgres:16` service container (throwaway credentials,
  not the development database used for manual verification) and wired
  `AUTH_PG_DSN` to it, so the live Postgres tests now also run in CI.
  This CI addition was not executed in this session (no way to run
  GitHub Actions from here); only the underlying test logic was
  verified, against the user's real Postgres instance.

`PostgresLoader`'s status is upgraded from ⚠️ (error paths only) to ✅
(verified) in the README's porting-status table.

### Not ported

- No remaining unported item: `PostgresLoader` is now fully verified
  (see above), and the Arqit sidecar is now verified against real Arqit
  peering too (see the Arqit sidecar entry above) — ✅ across the board
  in the status table.

## [0.1.1] — 2026-10-17

First release: a TypeScript port of `python/stls-core`, meant to secure
Node.js applications while interoperating byte-for-byte with existing
Python `stls-core` servers/clients (`stls-a2a`, `stls-mcp`).

### Critical — HKDF-Expand vs. full HKDF (`crypto.ts`)

The trickiest part of the entire port, because the failure would have
been **silent**: no exception, just a MAC/GCM tag that stops verifying
against a Python peer, easily mistaken for a bug somewhere else.

`StlsTransport` derives the AES-256 and HMAC-SHA256 keys from the
session key via `cryptography.hazmat.primitives.kdf.hkdf.HKDFExpand` on
the Python side — **only** the *expand* step of RFC 5869 §2.3, with the
session key passed in directly as the PRK (no *extract* step).

Node's `crypto` **exposes no equivalent**: `crypto.hkdfSync()`
implements the **full** HKDF (RFC 5869, extract-then-expand) and, given
the same input, produces a different derived key than `HKDFExpand`.
Using it in the wrong place would have made every Node `StlsTransport`
instance internally self-consistent (Node↔Node encrypt/decrypt would
have worked in tests) but **incompatible** with any envelope produced
by a Python peer — exactly the kind of bug a Node-only test could never
have caught.

Fix: `hkdfExpand()` in `crypto.ts` manually reimplements just the
expand step (RFC 5869 §2.3). For L=32 bytes = HashLen(SHA-256) it
reduces to a single `HMAC-SHA256(PRK, info ‖ 0x01)`, but the function
stays generic (looping over `T(i)` blocks) so it remains correct if the
derived key length ever changes.

Verified with a real vector, not by code inspection: a fixed session
key, an IV pinned via a monkeypatch of `os.urandom` on the Python side,
the same plaintext. Result: Node decrypts the envelope produced by
Python byte-for-byte (`iv`, `ciphertext`, `tag`, `mac` all identical)
and Python decrypts the envelope produced by Node with the same session
key. See `tests/interop/crypto.smoke.ts` and
`tests/interop/python_crypto_verify_node_envelope.py`.

**Non-obvious corollary**: Node's native `hkdfSync()` is instead the
**correct** choice in `providers/pqc.ts::deriveHybridKey()`, because
there the Python side uses `cryptography...hkdf.HKDF` (full
extract+expand, with the nonce as the salt) — not `HKDFExpand`. The two
derivations exist in the same package for different purposes (transport
keys vs. the hybrid PQC session key) and **require different HKDF
primitives**: using one in place of the other, in either direction,
breaks compatibility. Anyone extending this package must treat
`hkdfExpand()` (local) and `hkdfSync()` (native) as non-interchangeable,
not as two equivalent ways of "doing HKDF".

### Added

- **`crypto.ts`** — `StlsTransport`/`StlsEnvelope`: AES-256-GCM + HMAC-SHA256
  + HKDF-Expand. Verified bit-compatible with Python (see above).
- **`handshake.ts`** — the standard handshake with an HMAC
  proof-of-possession, a port of `stls_core_handshake.py`.
- **`session.ts` / `session-redis.ts`** — `InMemorySessionCache` and
  `RedisSessionCache`, the same Redis key layout as the Python side
  (`{prefix}:{session_id}` → JSON `{session_key, kid, created_at}`).
  Verified with a real `redis-server`: a session written by Node and
  read by Python, and vice versa, with a successful encryption
  round-trip on both sides.
- **`providers/base.ts`** — `KeySessionProviderBase` (fixed key, dev/test).
- **`providers/pqc.ts` / `handshake-pqc.ts`** — hybrid X25519 + ML-KEM-768.
  X25519 and ML-KEM-768 use `@noble/curves`/`@noble/post-quantum` (same
  author, raw-bytes API) instead of `pyca/cryptography` +
  `liboqs-python`. Different implementations of the same standards (RFC
  7748, NIST FIPS 203), verified interoperable at the protocol level
  with a real vector: a keypair generated by Node, ML-KEM encapsulation
  and X25519 DH performed by `liboqs-python`/`cryptography` on the
  Python side, decap/DH again on the Node side → the same final hybrid
  `session_key` (see `tests/interop/pqc-step*.ts` and
  `python_pqc_server_step.py`).
- **`providers/arqit-sidecar.ts`** + **`python/stls-core/sidecar/arqit_sidecar.py`**
  — Arqit SKA-Platform™ does not publish a Node SDK: peering stays on
  the Python side, and Node talks to a sidecar process via
  newline-delimited JSON-RPC over a Unix domain socket (one connection =
  one STLS session, the same "Option A" pattern as the Python
  `arqit_py` provider). Tested end-to-end (full handshake +
  encrypt/decrypt) with `provider_name=base` as the sidecar's backend —
  **not verified against real Arqit peering**, no SKA-Platform™
  credentials available in this development environment. Anyone
  deploying this in production with `provider_name=arqit_py` must
  validate it against a real Arqit deployment.
- **`auth/`** — a port of `stls_core.auth`: `AuthConfig`, `KeyRecord`,
  `AuditEntry`, `ValidationResult`, `hashKey`/`generateApiKey`,
  `StaticLoader`, `FileLoader` (native JSON, YAML via the optional
  `yaml` package with a JSON fallback if it is missing — the same
  behavior as the Python side with PyYAML), `RedisKeyCache`,
  `ApiKeyManager`, `ApiKeyManagerGroup`, `BackgroundRefresher` (with a
  per-namespace distributed lock, identical to `_try_acquire_lock`/
  `_release_lock` on the Python side). Verified with a real
  `redis-server`: OK/INVALID/EXPIRED/SCOPE_DENIED/REVOKED scenarios on
  `ApiKeyManager`, plus `FileLoader` against real JSON and YAML files.

### Design — deliberate choices, not a 1:1 port

- **`SessionCache` is async in Node, sync in Python.** `redis-py` is a
  synchronous/blocking client; there is no equally mature Node Redis
  client. To have a single interface valid for both the memory and the
  Redis backend, every `SessionCache` method is `Promise`-based —
  including `InMemorySessionCache`, where the implementation stays
  synchronous and the Promise resolves immediately. This propagates to
  `performHandshake()`/`performPqcHandshake()` (`await sessionCache.put(...)`).
- **`ApiKeyManager.validateRequest()` uses a `RequestLike` adapter**,
  not a concrete `Request` type: Python accepts a Starlette/FastAPI
  `Request` directly, but Node has no single canonical HTTP framework.
  `RequestLike` (`header()`, `queryParam()`, `path`, `remoteAddr`) can
  be implemented in a few lines by any framework (Express example in
  the README).

### Added (follow-up — completing the deferred items)

- **`auth/loaders-postgres.ts`** — a port of `PostgresLoader` using the
  optional `pg` package, the same table schema (`sf_api_keys`) and the
  same query as the Python side. Initially shipped with only the
  soft-fail error path tested (missing DSN or refused connection →
  empty list, never an exception — `tests/postgres-loader.smoke.ts`),
  because no Postgres server was available in the development
  environment (no root for `apt-get install postgresql`, no working
  Docker in the WSL sandbox).
- **`.github/workflows/stls-core-node-interop.yml`** +
  **`tests/run-interop-tests.sh`** — automate the entire manual test
  sequence described above (crypto, PQC, Redis session cache, auth, the
  Arqit sidecar) in a CI job triggered by changes to
  `node/stls-core/**` or `python/stls-core/**`. The job builds `liboqs`
  from source (pinned to `0.15.0`, the combination verified during this
  development), and uses Redis as a service container. The bash script
  was run and verified locally end-to-end before being wired into the
  workflow — building liboqs in CI is the only step not directly run in
  this session.

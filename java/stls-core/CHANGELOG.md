# Changelog

All notable changes to **stls-core (Java/JVM)** are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
Versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html),
and tracks the version of [`python/stls-core`](../../python/stls-core/CHANGELOG.md)
and [`node/stls-core`](../../node/stls-core/CHANGELOG.md), of which this
package is the Java/JVM port.

---

## [0.1.17] — 2026-12-13

No Java source changes from the async-blocking fix itself — kept
aligned with `python/stls-core` 0.1.17 / `node/stls-core` 0.1.17
(issue #115), which fixed `RedisSessionCache`'s synchronous-`redis-py`
blocking bug on the Python side only. `ai.stls.core.session.RedisSessionCache`
has always been built on Lettuce (async, `CompletableFuture`-friendly)
rather than a blocking client — Java never had this bug class to begin
with, same reasoning as `node/stls-core`'s own `session.ts`.

### Fixed
- **`SessionCache.has()` could say `true` for a session `get()` would
  already refuse to return** (found by external review, before this
  release ever went out — a different, real bug from the
  async-blocking one above, that Java had independently of it):
  `InMemorySessionCache.has()` checked only `containsKey`;
  `RedisSessionCache.has()` checked only `EXISTS` — neither applied
  the TTL/max-age expiry rules `get()` does. Both now replicate
  `get()`'s own expiry checks, non-mutating (no eviction, no TTL
  renewal) — pure reads, as a diagnostics-only method should be. No
  production call site is affected. Regression tests added for both
  backends (`InMemorySessionCacheTest`/`RedisSessionCacheTest`).

---

## [0.1.16] — 2026-12-12

Ports issues #99 (long-term handshake identity), #106 (protocol version
negotiation) and #100 (post-handshake anti-replay window) from
`python/stls-core` 0.1.16 / `node/stls-core` 0.1.16. Cut straight to
0.1.16, not 0.1.15 — this package has no 0.1.15 entry at all, because
issue #105 (the Redis-backed `PendingChallengeCache` / identity-challenge
cache, and its companion sync-Redis-I/O fix) was **not** ported here in
this iteration; see "Not included" below. The version number tracks
`python/stls-core`'s and `node/stls-core`'s release number per this
package's own versioning policy (see README), not feature-for-feature
parity — the same reasoning the 0.1.14 entry above already used to
explain skipping 0.1.13.

### Added
- `ai.stls.core.handshake.HandshakeIdentity` — static utility for the
  hybrid Ed25519 + ML-DSA-65 long-term handshake signature, full port of
  `stls_core_handshake_identity.py` / `handshake-identity.ts`:
  `ed25519GenerateKeypair`/`ed25519Sign`/`ed25519Verify`,
  `mldsaGenerateKeypair`/`mldsaSign`/`mldsaVerify` (verify methods never
  throw — malformed input returns `false`, matching Python/Node),
  `buildHandshakeIdentityTranscript` (byte-for-byte identical
  length-prefixed construction, cross-language verified — see below),
  and `handshakeIdentityRequired()` (reads
  `STLS_HANDSHAKE_IDENTITY_REQUIRED`). Built on BouncyCastle's
  lightweight crypto API (`org.bouncycastle.crypto.params.MLDSAParameters`
  / `Ed25519*Parameters`), not JCE `Signature` — same style as this
  package's existing `PqcCrypto`. `bcprov-jdk18on` 1.87 (already pinned
  for #94's ML-KEM) ships final FIPS 204 ML-DSA, confirmed by class
  inspection before writing any code.
- `HandshakeIdentitySigner`/`HandshakeIdentityVerifier` interfaces, and
  `StaticPinnedKeySigner`/`StaticPinnedKeyVerifier` — full port of the
  Python/Node static-pinned-key implementations. `StaticPinnedKeyVerifier`
  requires **both** signatures to verify when both trusted keys are
  configured (not "at least one passes"), matching the other two
  languages' deliberately-strict hybrid contract. `fromEnv()` reads
  `STLS_HANDSHAKE_IDENTITY_SIGNING_KEY_ED25519`/`_MLDSA` (signer side) and
  `STLS_HANDSHAKE_IDENTITY_TRUSTED_KEY_ED25519`/`_MLDSA` (verifier side).
- `ai.stls.core.antireplay` (new top-level package, mirroring Node's flat
  `anti-replay.ts` and Python's flat module) — `AntiReplayWindow`
  interface (`CompletableFuture<Boolean> checkAndMark(sessionId, iv)`),
  `InMemoryAntiReplayWindow` (`synchronized`, LRU + TTL, keyed on
  `sessionId + ":" + hex(iv)`), `RedisAntiReplayWindow` (Lettuce,
  single-round-trip atomic `SET NX EX`), `RedisAntiReplayWindowOptions`,
  and `AntiReplayWindowFactory.build()` (reads
  `STLS_ANTI_REPLAY_BACKEND` — `memory` default | `redis` —
  `STLS_ANTI_REPLAY_WINDOW_SECONDS`, `STLS_ANTI_REPLAY_CACHE_MAX`,
  `STLS_ANTI_REPLAY_REDIS_URL`/`_NAMESPACE`). Full port of
  `stls_core_anti_replay.py` / `anti-replay.ts`+`anti-replay-redis.ts`.
  Uses IV-based replay detection (not a sequence number) — same design
  decision made for Python/Node, since it needs no wire-format change
  and avoids cross-replica sequence-number coordination. Verified
  against a real disposable `redis-server` process the test spawns
  itself, including a two-replica-share-state case (two independent
  `RedisAntiReplayWindow` instances against the same Redis, proving the
  `SET NX` atomicity actually closes the race across processes).
  `InMemoryAntiReplayWindow`'s LRU cap (`STLS_ANTI_REPLAY_CACHE_MAX`)
  can evict an entry before its TTL expires under sustained load,
  silently shrinking the effective replay-protection window below
  `STLS_ANTI_REPLAY_WINDOW_SECONDS` — now logs a throttled
  (one-per-10s) warning when that happens, same fix made identically
  in Python/Node, following a GitHub review finding on #100.
- `HandshakePqc.performPqcHandshake` extended with full version
  negotiation (`StlsCoreConstants.SUPPORTED_PROTOCOL_VERSIONS`, highest
  mutually-supported version wins, `PqcHandshakeError` on no overlap) and
  identity signing (builds the transcript, signs it if a
  `HandshakeIdentitySigner` is configured — explicit parameter or
  `StaticPinnedKeySigner.fromEnv()` — else returns empty signatures).
  `PqcHandshakeRequest` gained `supportedProtocols` (new trailing field;
  a request with it `null`, e.g. from a pre-#106 caller, negotiates
  `STLS_VERSION` "1.0" exactly as before); `PqcHandshakeResponse` gained
  `identitySignatures` (new trailing field; both records are now
  `@JsonInclude(NON_NULL)`). New `HandshakePqc.verifyPqcHandshakeIdentity`
  and a matching check wired into `ClientHandshake.performPqcClientHandshake`
  (rejects the handshake if a verifier is configured and the signature
  is missing/invalid; separately rejects if `STLS_HANDSHAKE_IDENTITY_REQUIRED`
  is set but the client has no trusted key configured) — both mirror
  Python's/Node's client-side checks exactly.
- Backward compatibility: both record changes added a field without
  breaking existing callers — `PqcHandshakeRequest`'s 5-existing-arg call
  sites were updated to pass `null` explicitly (2 in tests); 
  `PqcHandshakeResponse` instead gained a secondary 9-arg constructor
  defaulting `identitySignatures` to `Map.of()`, so none of its ~9
  existing call sites needed changes (Jackson still targets the
  canonical 10-arg constructor for deserialization). `performPqcHandshake`
  and `PerformPqcClientHandshakeOptions` similarly gained
  overloads/fields rather than changing any existing signature.
- Cross-language verification: Ed25519 and ML-DSA-65 signatures produced
  in each language were verified in both other languages (Java↔Python,
  Java↔Node — Python↔Node had already been confirmed earlier), all 6
  directions passing. Additionally ran two full real end-to-end wire
  tests: a real Python client and a real Node client, each performing an
  actual PQC handshake (with identity signing enabled) against a real
  Java `com.sun.net.httpserver.HttpServer`-based server, both reaching
  "2.0" version negotiation, valid identity signature verification, and
  a full encrypt/decrypt round trip — the first time this package has
  been proven wire-compatible with either sibling implementation for any
  feature.
- 34 new JUnit tests (`HandshakeIdentityTest` 18, `AntiReplayWindowTest`
  11, `HandshakePqcIdentityTest` 5 — real client/server over
  `HttpServer`, mirroring Node's V01-V06 checks). `HandshakeIdentityTest`
  does not exercise `fromEnv()`/`handshakeIdentityRequired()` against
  explicitly-set env values (only the ambient-unset default) — JDK 21
  refuses the reflection needed to mutate `System.getenv()`
  (`InaccessibleObjectException`, `java.base` does not open `java.util`
  to the unnamed module, and no `--add-opens` is configured for this
  module); unlike `AtRestCipher`, `HandshakeIdentity`'s `fromEnv()` takes
  no overridable env-var-name parameter, by design, to keep its
  signature identical to Python's/Node's. Full suite: 251 tests passing,
  1 skipped (the pre-existing, unrelated `ArqitRealCloudEndToEndTest`
  gate), up from 217 before this entry.
- Unrelated gap closed along the way: `PostgresLoader` had never been
  verified against a real PostgreSQL instance (flagged as a caveat in
  its own Javadoc since the #94 port). `PostgresLoaderRealDbTest` (2
  tests, skipped unless `AUTH_PG_DSN` is set, same gating pattern as
  `ArqitRealCloudEndToEndTest`) now confirms the JDBC SQL and the
  row-to-`KeyRecord` conversion (`TEXT[]` array columns, `JSONB`
  metadata, `TIMESTAMPTZ` expiry, the `revoked` filter) round-trip
  correctly against a real server. Full suite now 253 tests, 3 skipped.
  Python's and Node's own `PostgresLoader`/`loaders-postgres.ts` remain
  unverified against a real database.

### Not included (by design, this iteration)
- Issue #105 (Redis-backed `PendingChallengeCache` / identity-challenge
  cache, and the sync-Redis-I/O fix that shipped alongside it in
  `python/stls-core`/`node/stls-core` 0.1.15) — out of scope for this
  iteration, which covers #99/#106/#100 only. Not yet started here.

---

## [0.1.14] — 2026-12-11

Continues the scaffold started for issue #94 (all increments below were
written while this was still an `[Unreleased]` section on version
0.1.12). Cut as 0.1.14 — not 0.1.13, which was never reached by this
package — to realign with the version `python/stls-core`/`node/stls-core`
moved to the same day via issue #109's Arqit SDK v26.06 sync (see the
final increment below, which is that same sync's Java half).

### Added
- `ai.stls.core.session` — `SessionCache` interface and
  `InMemorySessionCache` (LRU + idle TTL + absolute max-age, issue #6),
  full port of `stls_core_session.py`'s memory backend /
  `session.ts`'s `InMemorySessionCache`. Every method is
  `synchronized`, unlike the Python/Node originals (single-threaded
  call patterns there; a Spring Boot deployment is genuinely
  multi-threaded). `SessionCacheFactory.build()` reads
  `SESSION_CACHE_BACKEND`/`STLS_SESSION_CACHE_MAX`/`SESSION_CACHE_TTL`/
  `STLS_SESSION_TTL`/`SESSION_KEY_MAX_AGE_SECONDS`, same as Python/Node;
  `redis` is recognized but throws `UnsupportedOperationException`
  (not ported — no Redis client dependency pulled in yet).
  Verified with a JUnit mirror of `session.smoke.ts`'s M13-M16
  max-age cases.
- `ai.stls.core.handshake` — `HandshakeRequest`/`HandshakeResponse`
  (Jackson-annotated for the eventual `/stls/handshake`
  `@RestController`), `HandshakeError`, and `Handshake` with
  `performHandshake()`/`verifyHandshakeProof()` — full port of
  `stls_core_handshake.py` / `handshake.ts`. `performHandshake()` is
  `CompletableFuture`-based; see the class Javadoc for how a failure
  surfaces (wrapped in `CompletionException`, unlike Python's raise /
  Node's Promise rejection). Verified with a JUnit mirror of
  `handshake.smoke.ts`'s H01-H18 (the full issue #36 proof-tampering
  suite — session_id/kid/protocol/encryption/hmac/key_derivation each
  invalidate the proof if altered).

### Not included (by design, this iteration)
- No PQC handshake variant, no client-side HTTP handshake driver, no
  Redis-backed session cache, no auth, no encryption-at-rest.

### Added (later the same day)
- `ai.stls.core.providers.pqc` — `PqcCrypto` (ML-KEM-768 keygen/
  encap/decap, X25519 keygen/exchange, `deriveHybridKey` — full
  HKDF-SHA256 extract+expand, see `Hkdf.extract()` below), `PqcKeyStore`,
  `KeySessionProviderPqc`, `KeyProviderClientPqc`, `KeyProviderServerPqc`,
  `KeyProviderPqc`. Full port of `providers/stls_core_providers_pqc.py`/
  `providers/pqc.ts`, backed by BouncyCastle
  (`bcprov-jdk18on` bumped **1.78.1 → 1.87**: 1.78.1 only ships the
  pre-final draft "Kyber", not the standardized ML-KEM — confirmed by
  inspecting both jars' class lists before picking 1.87). The ML-KEM
  private key is kept as a live BC object, not raw bytes, unlike
  Python's/Node's plain `bytes`/`Buffer` — see `PqcCrypto`'s Javadoc for
  why. Not cross-language verified (no real liboqs-python/@noble vectors
  exercised) — own JUnit coverage only, including a full hybrid-KEM
  round trip between two independently-generated keypairs.
- `ai.stls.core.crypto.Hkdf.extract()` — HKDF-Extract (RFC 5869 §2.2),
  added alongside the existing `expand()` specifically so
  `providers.pqc`'s `deriveHybridKey` can do full HKDF (its two KEM
  shared secrets aren't already uniformly random, unlike the session
  keys `StlsTransport`/`HandshakeProof` expand).
- `ai.stls.core.handshake.HandshakePqc` (`performPqcHandshake`,
  `deriveSessionKeyClient`, `verifyPqcHandshakeProof`) plus
  `PqcHandshakeRequest`/`PqcHandshakeResponse`/`PqcHandshakeError`. Full
  port of `stls_core_handshake_pqc.py`/`handshake-pqc.ts`. Verified
  against the P01-P04 proof-tampering cases in `handshake.smoke.ts`,
  plus two full local round trips this iteration adds that neither
  Python nor Node has as a same-process unit test (both only exercise
  the real KEM via cross-language interop scripts): one through the
  `KeyProviderClientPqc` abstraction, one through the free-standing
  `deriveSessionKeyClient()` for a caller holding its own KEM keys.

### Not included (by design, still)
- No Arqit provider, no PQC key-provider factory dispatch (the plain
  `providers/..._factory.py`/`factory.ts` port — meaningful now that
  `base` and `pqc` both exist, just not done yet), no Redis-backed
  session cache, no auth, no encryption-at-rest.

### Added (later the same day, second increment)
- `ai.stls.core.httpretry.HttpRetry` — full port of
  `stls_core_http_retry.py`/`http-retry.ts`: same env vars
  (`STLS_HTTP_RETRY_ATTEMPTS` default 2, `STLS_HTTP_RETRY_BACKOFF_SECONDS`
  default 1.0), same transient-failure definition (thrown connection
  error or HTTP 502/503/504, never a 4xx or other 5xx), linear backoff.
  Built on `java.net.http.HttpResponse`; backoff delay via
  `CompletableFuture.delayedExecutor` rather than a blocking sleep.
- `ai.stls.core.handshake.ClientHandshake`
  (`performClientHandshake`/`performPqcClientHandshake`) — full port of
  `stls_core_client_handshake.py`/`client-handshake.ts`. Uses
  `java.net.http.HttpClient` (JDK 11+, built in) instead of pulling in a
  third-party HTTP library — Python needed httpx, Node used the global
  `fetch`, Java needs nothing new. New `PerformClientHandshakeOptions`/
  `PerformPqcClientHandshakeOptions` records (immutable, `with*` copy
  methods) stand in for Python's keyword arguments / the TS options
  object. Verified end-to-end against a real local
  `com.sun.net.httpserver.HttpServer` (also JDK built-in) running the
  actual `Handshake`/`HandshakePqc` server-side logic — a genuine
  client/server round trip over real HTTP, not a mock, for both the
  standard and PQC flows; also covers a wrong-key proof failure, a
  non-2xx response, and a malformed PQC response.
- Note: confirmed by re-reading `stls_core_client_handshake.py` that
  stls-core's client handshake itself has no session-expiry retry logic
  in any language — that concern lives one layer up (e.g. stls_a2a's
  `STLSHttpxTransport`), out of scope for this package. Updated this
  package's own `package-info.java` to say so explicitly.

### Not included (by design, still, second increment)
- No Arqit provider, no PQC key-provider factory dispatch, no
  Redis-backed session cache, no auth, no encryption-at-rest.

### Added (later the same day, third increment)
- `ai.stls.core.providers.KeyProviderFactory`/`KeySessionProviderFactory`
  — full port of `stls_core_providers_factory.py`/`providers/factory.ts`,
  simplified by construction rather than by omission: Node's version has
  to special-case `arqit_py` because it needs a role-specific sidecar
  socket (SERVER and CLIENT must be two different sidecar processes);
  Java's native `arqit` provider has no such concern at this layer, so
  `KeyProviderFactory.getProvider("arqit")` is just a recognized name
  that throws a clear "not implemented yet" `IllegalStateException`
  until `providers.arqit` exists, instead of the generic
  "unsupported provider" `IllegalArgumentException` for anything else.
  New `GetSessionProviderOptions` record (immutable, `with*` copies).

### Not included (by design, still, third increment)
- No Arqit provider (`KeyProviderFactory` already recognizes the name
  and fails clearly, but doesn't implement it), no Redis-backed session
  cache, no auth, no encryption-at-rest.

### Added (later the same day, fourth increment)
- `ai.stls.core.atrest.AtRestCipher` — full port of
  `stls_core_atrest.py`/`atrest.ts`: AES-256-GCM under a key derived
  from a locally-held wrapping key (KEK) plus a domain-separation
  label, via the same expand-only `Hkdf.expand` used elsewhere for
  byte-compatibility with Python/Node. Opt-in via
  `STLS_CORE_ATREST_KEY` (base64, 32 bytes); `fromEnv()` returns `null`
  when unset (caller falls back to plaintext with a warning) and
  throws if set but malformed. JDK-native (`javax.crypto`), no new
  dependency.
- `ai.stls.core.session.RedisSessionCache` — full port of
  `stls_core_session.py`'s Redis backend / `session-redis.ts`. Same
  Redis layout as Python/Node (interoperable on a shared instance): only
  the HKDF-derived AES/HMAC keys are persisted, never the raw session
  key (issue #20); optional whole-payload sealing via `AtRestCipher`
  when `STLS_CORE_ATREST_KEY` is set; sliding idle TTL via GETEX;
  absolute key-rotation max-age (issue #6), same as `InMemorySessionCache`.
  `StlsDirection` itself has no Jackson dependency — the `"c2s"`/`"s2c"`
  wire strings are converted to/from the enum locally in this class.
  Built on [Lettuce](https://lettuce.io/) 7.9.0 (async,
  `CompletableFuture`-friendly) — new dependency, same role as Node's
  `redis` npm package (a hard dependency there too, unlike Python's
  optional `[redis]` extra). `RedisSessionCacheOptions` (immutable,
  `with*` copies), same pattern as the other options records this port
  already has. `SessionCacheFactory.build()` now actually builds it for
  `SESSION_CACHE_BACKEND=redis` instead of throwing.
- `RedisSessionCacheTest` — verified against a real, disposable
  `redis-server` process the test spawns and tears down itself on an
  ephemeral port (self-contained, no external Redis needed to run
  `./gradlew test` — same philosophy as `ClientHandshakeTest`'s embedded
  `HttpServer`); skips gracefully if `redis-server` isn't on `PATH`.
  Covers put/get/remove/size/has, the R15-R18 max-age cases mirrored
  from node's `session.smoke.ts`, and direction (`c2s`/`s2c`)
  round-tripping. Does not exercise the `STLS_CORE_ATREST_KEY`
  integration itself (no env-var mutation anywhere in this test suite);
  `AtRestCipherTest` covers the cipher directly instead.

### Not included (by design, still, fourth increment)
- No Arqit provider, no auth.

### Added (later the same day, fifth increment)
- `ai.stls.core.auth` — full port of `stls_core_auth_models.py`/
  `stls_core_auth_loaders.py` and `auth/models.ts`/`auth/loaders.ts`/
  `auth/store.ts`/`auth/manager.ts`: `KeyRecord` (SHA-256 `keyId`,
  scope/endpoint checks, cross-language ISO-8601 timestamp parsing —
  accepts both the `"Z"` suffix this port writes and Python's
  `"+00:00"` offset), `ApiKeyCrypto` (`hashKey`/`constantTimeEqual`/
  `generateApiKey`), `AuthConfig` (static bearer/API-key config, kept
  for migration), `AuditEntry`/`AuditHook`/`AuditHooks`,
  `ValidationResult`, `AuthResult`, and `RequestLike` (the framework-
  agnostic adapter `ApiKeyManager.validateRequest` runs against).
- `ApiKeyLoader` implementations: `StaticLoader` (in-memory, plus
  `fromPlaintext`/`fromAuthConfig` migration factories), `FileLoader`
  (JSON only — Python/Node's YAML support is itself only an optional
  dependency that falls back to JSON when absent, so this port simply
  always takes that fallback path), and `PostgresLoader` (JDBC via a
  new, **eager** `org.postgresql:postgresql:42.7.15` dependency, unlike
  Python's lazy `asyncpg` import / Node's dynamic `pg` import — no
  reflection-free equivalent in Java; own minimal
  `BlockingQueue`-backed connection pool + a dedicated daemon
  `ExecutorService` for the blocking JDBC calls, keeping the
  `CompletableFuture`-based API non-blocking from the caller's side;
  **not verified against a real PostgreSQL instance** — none available
  in this sandbox, same caveat node/stls-core's own loader carries).
- `ApiKeyLoaderFactory`/`CreateLoaderOptions` — dispatches
  static/file/postgres via `AUTH_LOADER_BACKEND` or an explicit
  `LoaderBackend`.
- `RedisKeyCache` — full port of `auth/store.ts`'s `RedisKeyCache`,
  same Redis key layout (`{ns}:key:{id}`, `{ns}:revoked`,
  `{ns}:keys:index`) and distributed lock. **No MULTI/EXEC here**,
  unlike Node's own `store.ts`: Lettuce's MULTI/EXEC is
  connection-scoped (unsafe on a connection shared with other
  concurrent callers), unlike node-redis's client-side-batched
  `multi()` — every write here was already "best-effort" on the
  Python/Node side too (errors caught and ignored), so true atomicity
  was never required except for `releaseLock`'s compare-and-delete,
  which uses a single atomic Lua `EVAL` instead.
- `BackgroundRefresher` — periodic reload from the loader into the
  Redis cache, with a per-namespace distributed lock
  (`tryAcquireLock`/`releaseLock`); self-reschedules from inside each
  refresh's completion callback (mirrors Node's recursive
  `setTimeout`-after-completion), not a fixed-rate schedule.
- `ApiKeyManager`/`ApiKeyManagerGroup` — the main validation entry
  point (`validate`/`validateRequest`), manual key management
  (`revoke`/`addKey`), `health()`, and the `fromStatic`/`fromLoader`/
  `fromEnv`/`fromAuthConfig` factory methods, full port of
  `auth/manager.ts`.
- Verified with a JUnit mirror of `test_stls_core_auth.py`'s A01-A29
  cases (`KeyRecord`, `ApiKeyCrypto`, `AuthConfig`, `StaticLoader`,
  `ValidationResult`) plus the `FileLoader`, `RedisKeyCache`,
  `ApiKeyManager`, `ApiKeyManagerGroup` and `BackgroundRefresher`
  scenarios from node's `auth.smoke.ts` (OK/INVALID/EXPIRED/
  SCOPE_DENIED/REVOKED end-to-end, `health()`). The Redis-backed suites
  spawn and tear down their own disposable `redis-server` process on
  an ephemeral port, same self-contained pattern as
  `RedisSessionCacheTest` — `./gradlew test` needs nothing pre-running.

### Not included (by design, still, fifth increment)
- No Arqit provider — the only piece of `java/stls-core` left to port.

### Added (later the same day, sixth increment)
- `ai.stls.core.providers.arqit` — the Arqit key-store layer, full port
  of `stls_core_providers_keystore.py`: `ArqitKeyStore` (the common
  interface, deliberately plain/blocking rather than
  `CompletableFuture`-based, same split as the Python original between
  this layer and its caller), `InMemoryArqitKeyStore` (dev/test,
  single-process), `RedisArqitKeyStore` (multi-instance — built on
  Lettuce with its own dedicated `byte[]`-valued connection via
  `ByteArrayCodec`/`RedisCodec.of`, since key material is raw crypto
  bytes, not text; same `stls:ks:{ns}:key:{kid}`/`stls:ks:{ns}:pending`
  wire layout as Python; optional `STLS_CORE_ATREST_KEY` sealing via
  the existing `AtRestCipher`, label `"stls-core/keystore"`; the
  device-level owner lock from python/stls-core issue #38 — `SET NX
  EX` to claim, `SET XX EX` to renew, best-effort GET-then-DEL to
  release, same non-atomic choice as Python since it's a safety net
  against an operator mistake, not an adjudicated race), and
  `ArqitKeyStoreFactory` (`KEY_STORE_BACKEND`-driven selection, plus
  `buildOwnerLockStore()` for the separate base-namespace lock store).
  **No MULTI/EXEC** in `RedisArqitKeyStore`, same reasoning as
  `auth.RedisKeyCache`: Lettuce's MULTI/EXEC is connection-scoped,
  unlike redis-py's per-call pipeline, so commands are issued
  sequentially instead.
- `ai.stls.core.providers.arqit.KeySessionProviderArqit` — the
  `KeySessionProvider` that waits for a key from Arqit peering and
  serves it to a handshake, full port of `KeySessionProviderArqitPy`.
  Bridges this blocking key-store layer to the
  `CompletableFuture`-based `KeySessionProvider` interface via a
  dedicated daemon executor (mirrors Python's
  `loop.run_in_executor()`); serves a fresh, not-yet-delivered key on
  each call for a long-running SERVER-role instance (FIFO, or an exact
  kid via the `hintKid` parameter), serializing the whole
  resolve-then-claim sequence per instance with a `ReentrantLock` so
  concurrent handshakes on one shared instance can't race on which kid
  each one claims — same protocol-level guarantee as the Python
  original's narrower `asyncio.Lock`, just coarser-grained (a superset
  of its critical section, no behavioral difference since the extra
  calls it covers are idempotent). Added a `releaseSessionKeyData`
  default (no-op) method to `KeySessionProvider` itself for this —
  the Base/PQC providers don't need it, Arqit's does, to evict a kid
  from its key store once a session ends.
- Verified with a JUnit mirror of the keystore/session-provider
  behavior `stls_core_providers_keystore.py`/
  `stls_core_providers_arqit_py.py` document: add/get/remove/
  startupSeenKeys/waitForNewKey/markDelivered/owner-lock mutual
  exclusion for both backends, plus the session provider's
  pin/auto-resolve/FIFO/hint-kid/fallback-lookup/eviction behavior
  using `InMemoryArqitKeyStore` (no real Arqit cloud needed for any
  of this). The Redis-backed suite spawns and tears down its own
  disposable `redis-server` process, same self-contained pattern as
  every other Redis-backed test in this port.

### Not included (by design, still, sixth increment)
- The actual SDK-calling provider (`KeyProviderClientArqit`/
  `KeyProviderServerArqit`/`KeyProviderArqit`) — needs the real Arqit
  Java SDK jars, a real device identity config, and a live Arqit cloud
  session to negotiate keys against; none of that is exercisable by a
  disposable local JUnit test the way the key-store layer above is.
  See `ai.stls.core.providers.arqit`'s `package-info.java` for the
  full scoping note — this is the only thing left to port in
  `java/stls-core`.

### Added (later the same day, seventh increment)
- `ai.stls.core.providers.arqit` — the SDK-calling Arqit provider,
  full port of `KeyProviderClientArqitPy`/`KeyProviderServerArqitPy`/
  `KeyProviderArqitPy`: `ArqitDeviceConfig` (this port's own minimal
  JSON config schema — not Arqit's own `Config.java`), `ArqitKeyNotifier`
  (the SDK's `IKeyNotifier` callback adapter — Kotlin suspend function,
  implemented synchronously by ignoring its trailing `Continuation` and
  returning `null`, the same pattern the SDK's own example uses),
  `KeyProviderClientArqit` (initiator: authenticates, wires the
  reprovisioning fallback to `ProvisioningClient`, negotiates
  bilocation + up to 10 P2P keys in a dedicated daemon thread, joined
  with a 30s timeout before returning), `KeyProviderServerArqit`
  (receiver: same authentication/reprovisioning, listens for peering
  for the life of the process, with its own owner-lock renewal
  thread), and `KeyProviderArqit` (the `KeyProvider`, config path from
  `options.configPath` or `ARQIT_CLIENT_CONFIG`/`ARQIT_SERVER_CONFIG` —
  deliberately not `ARQIT_PY_*`, since this provider isn't a sidecar).
  `ArqitProviderSupport.START_LOCK` serializes `start()` process-wide,
  carried forward by analogy from python/stls-core's
  `_ARQIT_PY_START_LOCK` (confirmed by direct reproduction against the
  real cloud there) — this exact hazard is **not** independently
  confirmed for the real Java SDK, whose `AuthenticationClient`/
  `AuthenticationSessionManager` look more instance-oriented than
  Python's own singleton-based reimplementation, but the lock is kept
  as a cheap precaution regardless. Device registration is out of
  scope (assumed already done out-of-band against the same Arqit
  account/cluster used by `arqit_py`, exactly matching the Python
  originals' own scope — neither of them calls `RegistrationClient`
  either); only the "socket" transport is wired (MQTT and SSL client
  certs are deliberate gaps, explicitly rejected rather than silently
  ignored). `ai.stls.core.providers.KeyProviderFactory` now resolves
  `"arqit"` **reflectively** (`Class.forName`) instead of throwing
  "not implemented yet" — never a direct compile-time reference to
  `ai.stls.core.providers.arqit.KeyProviderArqit`, which would force
  the Arqit SDK jars onto the classpath for the entire module, even
  for callers who never touch Arqit.
- `build.gradle.kts` — `compileJava`/`compileTestJava` now exclude the
  four SDK-dependent source files above when `arqit_sdk/` is empty, so
  the rest of `java/stls-core` keeps building without the proprietary
  jars (`ArqitDeviceConfig` and the whole key-store layer from the
  previous increment have no such dependency and always compile).
  Also fixed two classpath-shadowing hazards discovered while wiring
  the real jars in for the first time, both root-caused and documented
  inline: every Arqit module jar bundles its own older BouncyCastle
  (breaks PQC/handshake tests if put on the **test runtime**
  classpath — fixed by never adding `testRuntimeOnly(arqitSdkJars)`,
  since nothing here needs live SDK objects at test runtime anyway),
  and the registration module's jar additionally bundles an older
  `junit-jupiter-api` missing `assertInstanceOf` (breaks
  `compileTestJava` module-wide — fixed by excluding that one jar,
  since registration is out of scope here regardless).
- Verified: `./gradlew build` succeeds identically whether
  `arqit_sdk/` holds the real proprietary jars or is absent (checked
  both ways directly, not just by inspection) — 215/215 tests pass
  either way, 0 skipped. **Not** verified: any of this increment's new
  code against a real Arqit device/cloud session — compiled and
  unit-tested (plus `ArqitDeviceConfig`'s own JSON-parsing coverage)
  against the real SDK's class/method signatures only, same caveat as
  `PostgresLoader`'s "not verified against a real PostgreSQL instance".

### Not included (by design, still, seventh increment)
- MQTT peering transport, SSL client certs for peering, device
  registration — see `package-info.java`'s "Deliberate gaps" section.
- Any live-cloud testing (authentication, provisioning, peering)
  against a real Arqit device — this is now the only thing standing
  between this provider and parity with python/stls-core's `arqit_py`.

### Fixed (later the same day, eighth increment)
- `ArqitDeviceConfig`/`KeyProviderClientArqit`/`KeyProviderServerArqit` —
  four real correctness bugs found by comparing against a separate,
  previously-verified-working real-cloud Java integration against the
  same Arqit account (not this repository): (1) `PeeringClientConfig`'s
  `mqttInitiatorManagesBrokerConnection`/`mqttPeeringTlsEnabled`/
  `mqttTopicPartitionPrefix` parameters were passed `null` — changed to
  `true`/`false`/`""` respectively, since the real SDK's Kotlin
  signature may not treat them as nullable despite the Java-visible
  boxed/reference types (risk: `NullPointerException` at construction,
  never reached by any unit test since none of them construct a real
  `PeeringClientConfig`); (2) the default `hashFunction`/
  `supportedHashFunctions` used `"SHA256"`-style names, not the
  hyphenated `"SHA-256"` form Java's own `MessageDigest` (and the real
  SDK) actually expect; (3) the default `curve` was `"P256"` (an
  unconfirmed guess) — changed to `"NoECDH"`, the value the verified
  reference actually uses; (4) `PeeringClientConfig`'s own
  socket-timeout parameter is in **seconds**, not milliseconds despite
  the field's `*Ms` name — default changed from `30_000` to `10`, kept
  the field name for JSON-schema stability but corrected the Javadoc
  and the value. Also stopped passing a literal `null`/`0` for
  `receiverIPAddress`/`receiverPort` on the SERVER role's
  `PeeringClientConfig` (unused there in practice, but the verified
  reference never leaves them null either) — `ArqitDeviceConfig` now
  defaults them to `"localhost"`/`8443`. None of this changes any
  already-passing test's *outcome* (no test exercised real SDK
  construction before or after), but it was real, latent, same-day
  risk ahead of the first live-cloud attempt — worth fixing before
  spending a real registration/authentication attempt on it, not after.

### Verified (later the same day, against the real Arqit cloud)
- Ran `KeyProviderClientArqit`/`KeyProviderServerArqit` end-to-end
  against the real Arqit SKA-Platform cloud (two freshly-registered
  throwaway devices, same account as `arqit_py`'s own devices):
  authentication succeeded for both roles, and bilocation key
  agreement delivered the identical 32-byte key to both sides
  (confirmed by comparing SHA-256 of the raw key bytes client-side vs.
  server-side via each one's own `KeySessionProvider`). This is the
  first confirmation of this port's real-cloud path, not just its
  unit tests.
- Found, root-caused and fixed a real bug: the subsequent P2P
  key-agreement loop (`agreeP2PKeyJavaCompat`, called up to 10x after
  the bilocation key) initially failed on its first call with
  `PeerFailedToReceiveMessageException: Zero length message received
  from receiver`. Cause: `ArqitKeyNotifier.notifyKey` only ever
  forwarded `KeyType.Bilocation` keys to `sdkKeyManager` — P2P keys
  were silently dropped, so the real SDK's own receiver-side P2P
  handshake step had nothing to resolve a P2P key's id against via
  `IKeyManager.getKey`, confirmed by comparing against a separate,
  previously-verified-working real-cloud Java integration against the
  same Arqit account, whose equivalent `KeyStore` forwards every key
  type unconditionally. Fixed by doing the same here. This exact gap
  exists identically in `python/stls-core`'s `arqit_py` (`notify_key`
  has the same `if key_type is BILOCATION` guard) — not a
  porting-introduced bug, but a real, pre-existing one worth flagging
  there too.
- Device registration itself stays intentionally out of scope for
  this package (same decision as `arqit_py`) — the two test devices
  were provisioned with a throwaway, not-committed utility script,
  used only for this verification.

### Fixed / Added (same real-cloud investigation, continued)
- `ArqitKeyNotifier` — besides the `sdkKeyManager` fix above, split
  where each key type goes: `KeyType.P2P` keys (the actual negotiated
  session keys) go into `keyStore` (the application-visible session
  FIFO `KeySessionProviderArqit` reads from); `KeyType.Bilocation`
  stays purely internal (only used via `getCurrentBilocationKey()` to
  seed the next `agreeP2PKeyJavaCompat` call), never reaching that
  FIFO. Mixing both types into one FIFO was tried first and found to
  make a real cloud session's actual delivery pattern (1 Bilocation +
  up to 10 P2P keys, all within well under a second) harder to
  reason about than necessary.
- Found (not fixed — a pre-existing, shared limitation, not a Java
  regression) that `InMemoryArqitKeyStore.waitForNewKey` only ever
  tracks the single most-recently-added key, not a true FIFO —
  confirmed identical in `python/stls-core`'s own `InMemoryArqitKeyStore`.
  Harmless for this port's own unit tests (which never deliver more
  than one key in a burst) and for real usage (one session, one key,
  resolved once), but means a SECOND blind
  `getSessionKeyIdentifier(null)` call back-to-back right after the
  first, from the same side, within the same initial burst, will time
  out — there is nothing new to find once the single "last key"
  pointer has already been consumed. Confirmed by direct
  reproduction against the real cloud. Worth a future increment on
  its own, in both languages, if the server role's "serve many
  handshakes over the process lifetime" design ever needs to resolve
  more than one key per burst without a hint.
- `ArqitRealCloudEndToEndTest` (new, committed) — a real-cloud
  end-to-end test, **skipped by default** (via `Assumptions`) unless
  `ARQIT_CLIENT_CONFIG`/`ARQIT_SERVER_CONFIG` point at real,
  already-provisioned device config files; never runs in CI or on a
  machine without real Arqit devices. Confirms the P2P fix above: the
  client resolves its session key blind, hands the exact kid to the
  server via `getSessionKeyIdentifier`'s `hintKid` parameter (never
  blind on the server side — sidesteps the `InMemoryArqitKeyStore`
  limitation above entirely, and mirrors how the not-yet-ported
  handshake layer is meant to use this interface), and both sides are
  asserted to agree on the exact same 32-byte key. `build.gradle.kts`
  only adds the Arqit SDK jars to `testRuntimeOnly` when those same
  two env vars are set, so the default `./gradlew test` run is
  completely unaffected (jars absent, test self-skips, no risk of the
  BouncyCastle-shadowing regression documented alongside). Verified
  green, isolated (`./gradlew test --tests ArqitRealCloudEndToEndTest`),
  against the real cloud: 9.5s, 1 passed, 0 skipped, 0 failed.
- CI: added `.github/workflows/java-tests.yml`, running this package's
  own test suite on every push/PR touching `java/stls-core/**` —
  mirroring `python-tests.yml`/`node-tests.yml`, which this package
  had no equivalent of before. No service containers: the
  Redis-backed tests spawn their own disposable `redis-server`
  process directly (not a TCP connection to a separate service), so
  the workflow just installs that one binary on the runner for real
  coverage instead of a silent skip. Confirmed green both with and
  without the (always-gitignored, CI never has them) Arqit SDK jars
  present — `ArqitRealCloudEndToEndTest` always skips here by design,
  same as `KeyProviderFactory`'s reflective-dispatch fallback keeping
  the rest of the module building without them.

### Added (Spring Boot sample, same day)
- `samples/server/22_server_springboot` / `samples/client/22_client_springboot`
  (new, outside this package's own directory) — the first real Spring
  Boot webservice built on `java/stls-core`: `@RestController`/
  `@SpringBootApplication`, embedded Tomcat, no sidecar process, no
  `stls-a2a`/`stls-mcp`. Same route shape and DIDComm-v2-shaped message
  envelope as `samples/{client,server}/13_*_core`'s Node pair, ported
  to `java/stls-core`'s own API (`Handshake`/`HandshakePqc`/
  `ClientHandshake`/`StlsTransport.encryptJson`/`decryptJson`/
  `KeySessionProviderFactory`). Gradle composite build
  (`includeBuild("../../../java/stls-core")`, no `publishToMavenLocal`
  step), own committed Gradle wrapper in each sample (launches
  standalone, no system-wide Gradle needed).
- Tested and confirmed PASS end to end against all three providers
  implemented so far (`base`, `pqc`, `arqit`) -- `arqit` against the
  real Arqit SKA-Platform cloud, reusing the already-provisioned
  throwaway device pair under `arqit_sdk/test-devices/`. See the
  samples' own READMEs for the full validation table and transcripts.
- Running the real Arqit SDK jars inside an actual Spring Boot process
  (rather than java/stls-core's own bare JUnit classpath) surfaced two
  further real conflicts, both fixed in the samples' `build.gradle.kts`/
  `WebConfig`, neither touching `java/stls-core` itself:
  1. The "-all.jar"s bundle the full slf4j-api and log4j-core/api
     libraries (confirmed via `unzip -l`: ~1500 entries each, not just
     a binder), code-signed -- colliding with Spring Boot's own Logback
     under the same packages (`SecurityException: signer information
     does not match`) and, even past that, winning SLF4J's
     `ServiceLoader` provider race with an incompatible bundled
     runtime. Fixed by re-zipping each jar into the sample's own
     `build/` directory with its signature files and its
     `org/slf4j/**`/`org/apache/logging/**` trees stripped before
     adding it to `runtimeOnly` -- every other (real, proprietary SDK)
     class copied through byte-for-byte.
  2. Separately, the same jars bundle an older `kotlinx-serialization`
     runtime (the SDK is Kotlin-based); Spring MVC auto-detects it and
     registers a Kotlin-serialization `HttpMessageConverter` candidate
     that fails with `NoSuchMethodError` against a newer API Spring
     6.2 expects. Left un-stripped this time (plausibly load-bearing
     for the Arqit SDK's own internal Kotlin code) -- instead,
     `WebConfig` (a `WebMvcConfigurer`) removes just that one
     converter from Spring's list, leaving Jackson (the only converter
     these samples actually use) untouched.

### Fixed (Spring Boot sample, 2026-12-11)
- A third classpath conflict surfaced by actually running the samples
  standalone (not caught by the same-day validation above): the same
  Arqit "-all.jar"s also bundle a full, older copy of
  `org/bouncycastle/**`. Because the re-zipped jars are added to
  `runtimeOnly` unconditionally for every `KEY_PROVIDER_NAME` (not
  just `arqit` — see the build script's own comment on why this isn't
  gated), a `pqc`-only run still had them on its classpath, and
  `PqcCrypto.x25519GenerateKeypair` picked up a method signature from
  the bundled older BouncyCastle instead of the pinned
  `bcprov-jdk18on:1.87` (`java/stls-core`'s own dependency) —
  `java.lang.NoSuchMethodError` on
  `org.bouncycastle.math.ec.rfc7748.X25519.generatePublicKey`. Fixed
  the same way as the slf4j/log4j conflict: `org/bouncycastle/**`
  (and its `META-INF/services/org.bouncycastle.*` SPI entries) is now
  also stripped before the jar is added to `runtimeOnly`. Re-verified
  `pqc` fixed on both samples, and re-verified `arqit` has no
  regression against the real cloud using the same already-provisioned
  device pair — the real Arqit SDK code needs no BouncyCastle API that
  the pinned 1.87 doesn't already provide.
- Both samples also generated an untracked `bin/` directory (VSCode's
  Java language server output, unrelated to Gradle's own `build/`) —
  added a repo-wide `bin/` rule to `.gitignore` (same pattern already
  existed, untracked, under `java/stls-core/bin/` itself).

### Known gap to carry into a future Java `stls-mcp` port (issue #103)
- `python/stls-core` 0.1.13 / `node/stls-core` 0.1.13 added
  `PendingChallengeCache`, a bounded, atomic-pop pending
  identity-challenge cache, to close a TOCTOU race (two concurrent
  requests sharing one signed presentation could both pass
  verification) and an unbounded-growth memory-exhaustion vector in
  the identity-presentation challenge gate (issue #15 gap #1 / #46).
  Not applicable here: that gate lives in `stls-mcp`'s
  `_AuthGateASGI`/`SecureA2AHTTPMiddleware`, not in `stls-core`
  itself, and neither has a Java port yet (issue #96, a planned Java
  `stls-mcp`, is still in its analysis phase — no code written). No
  code change in this package for #103; noted here only so the
  eventual #96 port builds the challenge cache atomic-pop-first from
  day one instead of reintroducing the race Python/Node already fixed.

### Changed (ninth increment — Arqit SDK v26.06 sync, issue #109)
- `arqit_sdk/` jars bumped to SDK v26.06: `arqit-quantumcloud-common`
  28.0.0, `-monitoring` 8.6.0, `-mqtt-common` 11.1.0, `-peering` 23.1.0,
  `-policy` 10.1.0, `-provisioning` 18.0.0, `-registration` 18.2.0 —
  all now **thin** jars (the SDK stopped shipping shaded `-all.jar`s),
  with their full transitive dependency set vendored alongside in a new
  `arqit_sdk/_shared-deps/` (122 jars: grpc/kotlin/kotlinx/ktor/
  jackson/micronaut/netty/log4j/okhttp/liboqs-java and the SDK's own
  split contract/crypto/domain jars). The old per-module `-all.jar`s are
  kept, not deleted, under `arqit_sdk/26.01/` for rollback. (All of
  `arqit_sdk/` stays gitignored, same as always — nothing proprietary in
  this commit.)
- `ArqitDeviceConfig`/`KeyProviderClientArqit`/`KeyProviderServerArqit` —
  a real, SDK-side breaking change, confirmed against the official
  `cli-app-java` v26.06 example rather than guessed: `AuthenticationClientConfig`/
  `ProvisioningClientConfig`/`PolicyClientConfig`/`PeeringClientConfig`
  replaced their five separate per-service URL fields
  (`authenticationApiUrl`/`userAuthenticationApiUrl`/`provisioningApiUrl`/
  `policyApiUrl`/`dsccApiOverrideUrl`) with one shared bare `domainName`
  (e.g. `"ska.quantum.cloud"`) plus a `useTls` flag — each service's own
  subdomain/scheme is now derived internally by the SDK. All four config
  classes also gained a new `httpConnectionTimeoutMs`, alongside the
  existing `httpRequestTimeoutMs`. `PeeringClientConfig` additionally
  grew five new trailing constructor parameters for MQTT inflight limits
  and inbound rate-limiting; this provider passes the same literal
  defaults the official example does (`mqttMaxInflightMessages=30`) and
  disables rate-limiting (`rateLimiterEnabled=false`), preserving this
  provider's pre-26.06 behavior rather than opting into the new limits
  blind. `ArqitDeviceConfig`'s own JSON schema changed to match
  (`domainName`/`useTls` replacing the five URL fields;
  `ArqitDeviceConfigTest` and the two real test-device configs under
  `arqit_sdk/test-devices/` updated accordingly).
- `SocketInitiatorClient.agreeBilocationKeyJavaCompat`/
  `agreeP2PKeyJavaCompat` both gained a new trailing `MLKEM` parameter
  (a plain two-value Kotlin enum, `NoKEM`/`ML_KEM_1024` — no new crypto
  dependency). Both call sites now pass `MLKEM.NoKEM`, preserving this
  provider's existing classical-only bilocation/P2P key agreement;
  wiring the SDK's own hybrid-PQC bilocation is deliberately left for a
  future increment, not silently opted into here.
- New runtime-only requirement, found only by actually running
  `ArqitRealCloudEndToEndTest` against the real cloud (invisible at
  compile time): SDK v26.06's internal HTTPS client
  (`BCSSLContextProvider`, used by every real device-auth/provisioning/
  policy call) now requires FIPS BouncyCastle
  (`org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider`) to be
  present at runtime, which the SDK does not bundle itself. Vendored the
  four FIPS jars (`bc-fips`/`bcpqc-fips`/`bctls-fips`/`bcutil-fips`) into
  a new, separate `arqit_sdk/_fips-deps/`, wired into `testRuntimeOnly`
  **only** under the pre-existing `ARQIT_CLIENT_CONFIG`/
  `ARQIT_SERVER_CONFIG` gate that already isolates
  `ArqitRealCloudEndToEndTest` — never added to `compileOnly`/
  `testCompileOnly`/the default test runtime. Deliberately kept apart
  from this package's own pinned `bcprov-jdk18on:1.87` (used by
  `providers.pqc`): FIPS and non-FIPS BouncyCastle share the same
  `org.bouncycastle.jcajce.provider.*` package namespace and are not
  meant to coexist on one classpath — exactly why this real-cloud test
  already had to run in isolation, now for a second, unrelated reason.
- Verified: a fresh (`--rerun`, not cache-served) `./gradlew test`
  confirms this change has no effect on the default suite —
  `PqcCryptoTest` 8/8, `ClientHandshakeTest` 5/5, `HandshakePqcTest`
  8/8, `HandshakeTest` 13/13, all 0 failures/errors, `_fips-deps` absent
  from that classpath as intended. `ArqitRealCloudEndToEndTest`, run in
  isolation with the FIPS jars present, passed against the real Arqit
  cloud (1 test, 5.1s) — a genuine real P2P session-key agreement
  through the fully-updated v26.06 integration, not just a compile-time
  signature match.

---

## [0.1.12] — 2026-12-10

Initial scaffold. Part of issue #94 (java/jvm: stls-core port for
Spring Boot). Matches the version already live for `python/stls-core`
and `node/stls-core`, even though only part of their surface is ported
yet — see README.md "Porting status".

### Added
- Gradle project (Kotlin DSL), Java 17 toolchain with Foojay
  auto-download, `ai.stls:stls-core` group/artifact.
- `ai.stls.core.StlsCoreConstants` — 1:1 port of `stls_core_constants.py`
  / `constants.ts`, minus the Node-sidecar-only `ENV_ARQIT_PY_*` vars
  (not applicable: the Java Arqit provider will be native, not a
  sidecar — see README.md).
- `ai.stls.core.crypto` — full port of `stls_core_crypto.py` /
  `crypto.ts`: `Hkdf` (HKDF-Expand, RFC 5869 §2.3), `StlsEnvelope`,
  `StlsTransport` (AES-256-GCM + HMAC-SHA256, legacy and
  per-direction/c2s-s2c key derivation), `HandshakeProof`
  (`computeHandshakeProof`, issue #36), `DerivedKeys`, `StlsDirection`.
  JDK-native (`javax.crypto`/`java.security`), no extra dependency.
  Verified with a JUnit mirror of `crypto.smoke.ts` /
  `test_stls_core_crypto.py` (T01-T22 + the handshake-proof checks;
  T19/T23 have no Java equivalent — `StlsDirection` is a type-safe enum,
  so there is no reachable "invalid direction string" to reject).
- `ai.stls.core.providers` — `KeyProvider`/`KeyProviderClient`/
  `KeyProviderServer`/`KeySessionProvider` interfaces (async via
  `CompletableFuture`, mirroring Node's Promise-based ones) and the
  `base` provider (`providers/base/`, fixed key, dev/test) — full port
  of `providers/..._base.py` / `providers/base.ts`.
- Package layout (with `package-info.java` only, pointing at the exact
  Python/Node source to port next) for `providers.pqc`, `providers.arqit`,
  `session`, `handshake`, `auth`, `atrest`, `httpretry` — not implemented.
- `build.gradle.kts` wiring for the Arqit SKA-Platform™ Java/Kotlin SDK
  as local, gitignored jars (`arqit_sdk/`) — never committed to this
  repository, same rule as `python/stls-core/arqit_wheels/`.

### Not included (by design, this iteration)
- No session cache, no handshake endpoint/client, no auth, no
  encryption-at-rest, no PQC or Arqit provider implementation yet.
- No Spring Boot integration (filter/interceptor wiring) — out of scope
  for this package; issue #94's Spring-specific pieces belong in a
  separate module once this one has a handshake and a transport to
  wire up.

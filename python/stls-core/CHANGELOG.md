# Changelog

All notable changes to **stls_core** are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
Versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.1.17] — 2026-12-13

### Fixed
- `RedisSessionCache` now uses `redis.asyncio`, not the synchronous
  `redis-py` client (issue #115, same bug class as #105's
  `RedisPendingChallengeCache` fix, explicitly tracked as the pending
  follow-up in that version's own CHANGELOG entry above) — the
  synchronous client's `set()`/`getex()`/`delete()`/`keys()` calls are
  real blocking network I/O, previously invoked un-awaited from
  `perform_handshake()`/`perform_pqc_handshake()`
  (`stls_core_handshake.py`/`stls_core_handshake_pqc.py`),
  `StlsMcpMiddleware._handle_http()`, and
  `SecureA2AHTTPMiddleware.get_transport()`, blocking the whole event
  loop for the duration of each Redis round trip — not just the
  request in flight.
  - `SessionCacheBase.put()`/`get()`/`remove()`/`purge_expired()` are
    now `async def` on both backends (`InMemorySessionCache` too, for
    interface uniformity — Python has no `await`-tolerant syntax for
    mixing sync and async implementations of the same interface).
  - `SessionCacheBase.__len__`/`__contains__` are dropped from the ABC
    — Python has no async protocol for either dunder — replaced by
    `async def size()`/`async def has(session_id)`, matching the
    naming `node/stls-core`'s own `session.ts` already used
    (`size(): Promise<number>`, `has(): Promise<boolean>`).
    `InMemorySessionCache` keeps its own concrete, synchronous
    `__len__`/`__contains__` in addition, for any non-polymorphic
    caller that only ever holds this concrete class (same precedent as
    `InMemoryPendingChallengeCache`'s `__len__` in #105).
    `RedisSessionCache` has no `__len__`/`__contains__` at all, only
    the async `size()`/`has()` above.
  - `stls-a2a`'s `SecureA2AHTTPMiddleware.get_transport()` is now
    `async def` — its two call sites were already inside `async def`
    functions, so this doesn't propagate any further up the call
    chain.
  - A breaking change to a public interface, released as a patch — same
    precedent as #105's identical-category change to
    `PendingChallengeCacheBase`.
- **`SessionCacheBase.has()` could say `True` for a session `get()`
  would already refuse to return** (found by external review, before
  this release ever went out): `InMemorySessionCache.has()` checked
  only dict membership; `RedisSessionCache.has()` checked only
  `EXISTS` — neither applied the TTL/max-age expiry rules `get()`
  does. A session past its absolute `SESSION_KEY_MAX_AGE_SECONDS`
  (issue #6), checked by `has()` before anything else ever calls
  `get()` on it, would incorrectly read as still tracked (Redis's own
  idle-TTL hasn't necessarily fired by then, and the in-memory dict
  entry is never proactively evicted). Both now replicate `get()`'s
  own expiry checks, non-mutating (no eviction, no TTL renewal) — pure
  reads, as a diagnostics-only method should be. No production call
  site is affected (`has()` is not called anywhere outside tests
  today), but the public contract is now actually honored. Regression
  tests added for both backends (M17/R22,
  `test_stls_core_session_cache.py`).

---

## [0.1.16] — 2026-12-12

### Added
- `stls_core_handshake_identity.py` (issues #99, #106) — long-term
  handshake identity + protocol version negotiation, closing a gap the
  existing HMAC proof can't: it only shows the client and server
  derived the SAME session key, not WHICH server, so a two-sided MITM
  running its own honest KEM exchange independently with each real peer
  is otherwise undetectable.
  - `PQCHandshakeRequest.supported_protocols` (issue #106): the server
    negotiates the highest common version with `SUPPORTED_PROTOCOL_VERSIONS
    = ("1.0", "2.0")`, failing closed (`PQCHandshakeError`) on no
    overlap. A pre-#106 client that never sends this field is treated
    as supporting only its legacy `protocol` value, never silently
    upgraded.
  - Hybrid Ed25519 + ML-DSA-65 signature over the handshake transcript
    (`build_handshake_identity_transcript()`), which — unlike the HMAC
    proof — covers `server_x25519_public_key`/`mlkem_ciphertext` too:
    required to defeat a splice attack where an attacker relays a
    genuinely-signed response from an unrelated exchange with its own
    freshly-generated KEM material spliced in. `HandshakeIdentitySigner`/
    `HandshakeIdentityVerifier` are pluggable (same shape as
    `KeySessionProvider`); the default `StaticPinnedKeySigner`/
    `StaticPinnedKeyVerifier` use static pinned keys (SSH host-key-
    pinning spirit) since `stls-core` cannot depend on `stls-identity`'s
    trust registry without a dependency cycle.
  - `perform_pqc_handshake()`/`perform_pqc_client_handshake()` both
    resolve `identity_signer`/`identity_verifier` internally from
    `STLS_HANDSHAKE_IDENTITY_SIGNING_KEY_*`/
    `STLS_HANDSHAKE_IDENTITY_TRUSTED_KEY_*` when not passed explicitly —
    `stls-mcp`'s and `stls-a2a`'s existing call sites need no changes.
    `STLS_HANDSHAKE_IDENTITY_REQUIRED=true` makes a missing/invalid
    signature fail the handshake outright. Disabled by default — zero
    behavior change until configured.
- `stls_core_anti_replay.py` (issue #100) — `AntiReplayWindowBase`/
  `InMemoryAntiReplayWindow`/`RedisAntiReplayWindow`/
  `AntiReplayWindowFactory`: rejects a post-handshake encrypted message
  whose IV has already been seen, within a bounded time window, for the
  same `session_id`. Deliberately tracks the IV every `encrypt()` call
  already generates (96 random bits, already required to be fresh per
  message for AES-GCM's own security) rather than adding a new
  sequence-number field — a cross-replica-coordinated counter would be
  needed otherwise, since a `StlsTransport` can be reconstituted from
  shared derived keys on more than one server replica (issue #20), and
  two replicas independently incrementing their own local counter could
  both assign the same sequence number to two distinct legitimate
  messages. No envelope or `StlsTransport` changes. `RedisAntiReplayWindow`
  uses `redis.asyncio` and a single atomic `SET NX EX` round trip.
  Disabled by default — a caller must explicitly pass
  `AntiReplayWindowFactory.build()` as `anti_replay=` to `stls-mcp`'s/
  `stls-a2a`'s middleware constructors to enable it.
- Follow-up fix (GitHub review of #100): `InMemoryAntiReplayWindow`'s
  LRU cap (`STLS_ANTI_REPLAY_CACHE_MAX`) could silently evict an entry
  before its TTL expired under sustained load, shrinking the effective
  replay-protection window below `STLS_ANTI_REPLAY_WINDOW_SECONDS` with
  no signal to the operator. Now logs a throttled (one per 10s) warning
  when that happens, same fix made identically in Node and Java.

### Fixed
- `create_pqc_a2a_transport()` (`stls-a2a`'s `stls_a2a_integration.py`)
  re-implements the PQC client handshake independently of
  `perform_pqc_client_handshake()` rather than calling it — this is the
  path `ContextualSecureRemoteA2aAgent`/`SecureSessionManager` and
  `sofia-client-secure`'s `secure_transport.py` actually use. It now
  gets the same identity-verification treatment described above (fixed
  in `stls-a2a`, listed here since the underlying primitives are
  `stls-core`'s).

---

## [0.1.15] — 2026-12-12

### Added
- `RedisPendingChallengeCache` (issue #105) — Redis-backed backend for
  the pending identity-presentation challenge store, for multi-replica
  server deployments: a challenge minted by one `stls-mcp`/`stls-a2a`
  server replica is now visible to whichever replica handles the
  client's retry, instead of only existing in the process that minted
  it. `pop()` uses Redis `GETDEL` (atomic read+remove, closing #103's
  TOCTOU race across replicas too, not just within one process);
  `issue()` sets a native Redis TTL (an unanswered challenge expires on
  its own); `restore_if_absent()` uses `SET NX` and restores only the
  REMAINING TTL window (computed from the original `minted_at`), not a
  fresh one. Optional encryption at rest via `STLS_CORE_ATREST_KEY`
  (issue #20), same opt-in posture as `RedisSessionCache`/
  `RedisArqitKeyStore`.

### Fixed
- `RedisPendingChallengeCache` now uses `redis.asyncio`, not the
  synchronous `redis-py` client (found via external review before this
  version ever shipped) — the synchronous client's `set()`/`getdel()`
  calls are real blocking network I/O, and were being invoked
  un-awaited from `stls-mcp`'s/`stls-a2a`'s `async def
  _check_identity_async()`, blocking the whole event loop on every
  identity-presentation check, not just the one in flight.
  `PendingChallengeCacheBase.issue()`/`pop()`/`restore_if_absent()` are
  now `async def` on both backends (`InMemoryPendingChallengeCache`
  too, for interface uniformity — Python has no `await`-tolerant
  syntax for mixing sync and async implementations of the same
  interface). `PendingChallengeCacheBase.__len__` was dropped from the
  ABC (no caller used it on the Redis backend; it remains a concrete,
  synchronous convenience method on `InMemoryPendingChallengeCache`
  only). The identical, pre-existing bug in `RedisSessionCache` is
  tracked separately as issue #115 — deliberately not fixed here, to
  keep this change contained.
- `PendingChallengeCacheBase` (ABC) and `PendingChallengeCacheFactory`
  (env-var-driven backend selection, `IDENTITY_CHALLENGE_CACHE_BACKEND`
  — `memory` default | `redis`), mirroring `SessionCacheBase`/
  `SessionCacheFactory`'s existing pattern. The previous concrete class
  is renamed `InMemoryPendingChallengeCache`; `PendingChallengeCache`
  stays exported as a backward-compatible alias of it — no change for
  existing callers that keep using the memory backend.
- New env vars (Redis backend only — unset, nothing changes):
  `IDENTITY_CHALLENGE_CACHE_BACKEND`, `IDENTITY_CHALLENGE_CACHE_REDIS_URL`,
  `IDENTITY_CHALLENGE_CACHE_REDIS_NAMESPACE`,
  `STLS_IDENTITY_CHALLENGE_TTL_SECONDS` (fallback only; real callers pass
  their own TTL constant explicitly).

### Fixed
- `stls-mcp`/`stls-a2a`'s identity-challenge `minted_at` now uses
  `time.time()` instead of `time.monotonic()`. Harmless on the
  in-memory backend (single process, any consistent clock works), but
  would have silently broken freshness checking against the new Redis
  backend — `time.monotonic()`'s origin is arbitrary per process, so a
  value minted by one replica is meaningless when read back by another.

---

## [0.1.14] — 2026-12-11

### Changed
- Synced the vendored Arqit SKA-Platform™ Python SDK wheels to
  v26.06 (`arqit-skaplatform-common` 21.0.0 → 21.6.0, `-monitoring`
  3.0.0 → 3.1.0, `-mqtt-common` 5.0.0 → 5.2.0, `-peering` 20.0.0 →
  20.2.1, `-registration` 12.0.0 → 12.3.0; `-policy` and
  `-provisioning` unchanged). Old wheels kept under
  `arqit_wheels/26.01/` for rollback. Verified against every import
  and call signature `stls_core_providers_arqit_py.py` uses (no
  breaking changes), and against the real Arqit cloud: peering,
  handshake, AES-256-GCM/HMAC roundtrip, and key eviction all still
  pass; a 3-way same-device concurrency race ran clean. The
  `DeviceMetadata` singleton our `_ARQIT_PY_START_LOCK` workaround
  exists for is unchanged in the new SDK, so that workaround stays.
  `arqit-skaplatform-common` now pins `Brotli==1.2.0` (was
  `==1.1.0`); the `brotli>=1.2.0` override in `stls-a2a`'s
  `pyproject.toml` is likely redundant now but was kept rather than
  dropped on a guess.

### Fixed
- `tests/test_arqit_py_redis_replicas_real.py` is stale: it starts
  every replica as `ARQIT_PY_DEVICE_ROLE=owner`, which issue #38's
  own owner-lock guard now refuses for a second process on the same
  device — unrelated to this SDK sync, just surfaced by re-running it
  against the new wheels. `main()` now exits cleanly with an
  explanatory message for `N>1` instead of letting replica 1 crash
  with a raw `RuntimeError`. Rewriting it to the correct one-owner +
  N-consumer (`create_consumer_session()`) pattern is left for a
  dedicated pass, not bundled into this version sync.

---

## [0.1.13] — 2026-12-11

### Added
- `PendingChallengeCache` (`stls_core_identity_challenge_cache.py`,
  re-exported from the package root) — bounded, atomic-pop pending
  identity-challenge store, factored out of `stls-mcp`'s
  `_AuthGateASGI` and `stls-a2a`'s `SecureA2AHTTPMiddleware`, which
  each used to duplicate a plain `Dict[str, Tuple[str, float]]` for
  this (issue #103). Fixes two gaps in the shared shape:
  - TOCTOU race on challenge consumption: the old read-then-pop-on-
    success ordering let two concurrent requests for the same
    session_id both read the same still-cached challenge before
    either removed it, so both could independently pass verification
    against one signed presentation. `pop()` is now the only read —
    there is no separate `get()` a caller could use to reintroduce
    the race.
  - Unbounded growth: a session that triggered a challenge and never
    completed it used to live in the dict forever. `issue()` now
    evicts the oldest pending challenge (LRU) once
    `STLS_IDENTITY_CHALLENGE_CACHE_MAX` (default 4096) entries are
    pending.
  Multi-replica sharing (Redis-backed) stays out of scope — tracked
  separately as issue #105.

### Fixed (same day, found via external review of the above)
- `PendingChallengeCache.restore_if_absent()` didn't enforce the
  bound: only `issue()` evicted to stay under `max_size`, so a burst
  of verifier-service errors restoring already-popped entries could
  push the cache to roughly double its configured maximum. Both
  insertion paths now share one `_make_room()`, so the bound holds no
  matter which one grows the cache.
- `max_size` (explicit or via `STLS_IDENTITY_CHALLENGE_CACHE_MAX`) is
  now validated at construction — rejects non-positive and
  non-integer values with `ValueError` instead of misbehaving later
  (`max_size=0` used to reach `OrderedDict.popitem()` on an empty
  store and raise `KeyError` on the very first `issue()` call).

### Fixed (same day, second review pass)
- The `max_size` validation above still let a non-`int` value through
  when passed directly to the constructor (only the
  `STLS_IDENTITY_CHALLENGE_CACHE_MAX` env-var path went through
  `int()` first) — `max_size=float("nan")` compared `False` to every
  `<= 0`/`>= ` check and silently disabled the bound again. Now checks
  `isinstance(max_size, int)` explicitly, both paths.
- `__init__.py`'s `__version__` constant was still `"0.1.12"` while
  `pyproject.toml` had already moved to `0.1.13`.

---

## [0.1.12] — 2026-12-02

### Fixed
- Real production symptom, found via `samples/client/sofia-client-secure`:
  `perform_client_handshake()`/`perform_pqc_client_handshake()` — used by
  `establish_session()` for **every** key provider (base, arqit_py, pqc
  alike) — had no retry at all, so a target still cold-starting (e.g. a
  Cloud Run instance scaled to zero) failed the handshake outright on a
  transient connection error or a 502/503/504, with no second attempt.
  `stls-a2a` and `stls-mcp` both inherit the fix unmodified, since they
  call into this module rather than duplicating the handshake HTTP call.

### Added
- New shared retry policy module, `stls_core_http_retry.py`
  (`request_with_retry`/`send_with_retry`/`stream_with_retry`, all
  re-exported from the package root). Retries only a transient
  *infrastructure* failure — a connection error, or an HTTP
  502/503/504 — never a 4xx or any other 5xx.
  - `STLS_HTTP_RETRY_ATTEMPTS` (default 2) and
    `STLS_HTTP_RETRY_BACKOFF_SECONDS` (default 1.0, linear backoff)
    environment variables.
  - Wired into `perform_client_handshake()`/`perform_pqc_client_handshake()`.
  - `stls-a2a` 0.1.18 moved its own (newly-added, same-shaped) retry
    helper here and now imports it from `stls_core` instead, so its
    `SecureA2ATransportAdapter`/`A2AClient` call sites share the exact
    same policy and env vars as this package's handshake — no
    provider-specific behavior anywhere in the retry logic itself.

### Known limitation (documented, not fixed in this version)
- `arqit_py`'s own device authentication/peering
  (`KeyProviderClientArqitPy.start()`/`KeyProviderServerArqitPy.start()`
  → the vendored Arqit SDK's `authenticate_device()`) is **not** covered
  by this retry policy: it goes through the SDK's own synchronous
  `requests` calls (a closed-source dependency, fixed 15s timeout, zero
  retries of its own), a fundamentally different transport from the
  async `httpx` calls this module retries. See this README's "Client-
  Side HTTP Retries" and "Available extras" (`arqit_py` notes) sections
  for the existing, separate concurrency/locking mitigations already in
  place around that SDK.

## [0.1.11] — 2026-11-22

Exports `AtRestCipher` (issue #20) from the package's public `__init__.py`
— it already existed and was already used internally by
`RedisKeyStore`, but wasn't importable by sibling packages. Needed by
`stls-identity` (issue #49) to encrypt its own Redis-backed signing-key
keystore at rest, reusing the same KEK/domain-separation-label pattern
instead of duplicating the implementation. No behavior change for any
existing caller. Also corrects `__version__` in `__init__.py`, which
had drifted from `pyproject.toml`'s actual version since 0.1.8.

## [0.1.10] — 2026-11-19

Adds a consumer-only role for `arqit_py` server-role sessions and a
device-level owner lock (issue #38), prompted by directly bricking a
real throwaway Arqit device while validating one device shared across
Redis-backed replicas: two independent processes authenticating the
same device identity at once — even sequentially, not just
concurrently — got it "factory reset" and locked out entirely on the
real cloud, requiring a manual deregister/re-register to recover.

### Added

- **`ARQIT_PY_DEVICE_ROLE=consumer`**: a new way to get a
  `KeySessionProviderArqitPy` SERVER session bound directly to the
  shared Redis-backed key store, without ever calling `start()` /
  authenticating the device — for horizontally-scaled replicas that
  should only read keys an `owner` process elsewhere already put in
  Redis. Wired into `KeySessionProviderFactory.get_session_provider()`,
  so `stls-a2a`/`stls-mcp` and the Node sidecar pick it up for free.
  Default (`ARQIT_PY_DEVICE_ROLE` unset, or `"owner"`) is unchanged —
  this is purely additive. Requires `KEY_STORE_BACKEND=redis`
  (fails fast otherwise) and, deliberately, does NOT require the
  `[arqit_py]` extra/wheels at all — nothing on this path imports
  `uk.arqit.device.*`.
- **Device-level owner lock**
  (`ArqitKeyStoreFactory.build_owner_lock_store()`,
  `stls:ks:{namespace}:device-lock:owner-lock`): a cheap safety net
  (SET NX EX, not leader election) claimed by
  `KeyProviderServerArqitPy.start()` (held and renewed for the life of
  the process) and `KeyProviderClientArqitPy.start()` (held only for
  that one call). A second process trying to authenticate the same
  device identity while the lock is held fails fast with a clear
  error instead of repeating the incident above. Scoped to the base
  `KEY_STORE_REDIS_NAMESPACE`, independent of the CLIENT role's own
  per-instance session-key namespace, so it actually catches two
  CLIENT replicas for the same device — not just two SERVER ones.
  `ARQIT_PY_DEVICE_ROLE=consumer` sessions never touch this lock.
- New env var `ARQIT_PY_OWNER_LOCK_TTL` (default: 60 seconds).
- **`sidecar/arqit_device_agent.py`**: a standalone process whose only
  job is to own the device (call `start()`, feed Redis) — no
  HTTP/A2A/MCP serving of its own, with `/healthz`/`/livez` for
  Kubernetes probes. The actual runnable artifact for the "one owner,
  N consumers" topology above. New
  [`samples/server/16_server_device_agent/`](../../samples/server/16_server_device_agent/README.md)
  demonstrates it end-to-end: one device-agent + two
  `ARQIT_PY_DEVICE_ROLE=consumer` `server.py` replicas sharing one
  device, with zero code changes to `server.py` itself.

### Fixed

- `KeyProviderClientArqitPy.start()`/`KeyProviderServerArqitPy.start()`
  always passed `reprovision_handler=None` to
  `AuthenticationSessionManager` — the one time the SDK's own
  bootstrap→provisioned fallback is reached, it would crash with
  `TypeError` instead of actually reprovisioning. Now wires the real
  `ProvisioningClient.transition_provisioning_state`.

## [0.1.9] — 2026-11-17

Widens the STLS handshake proof (issue #36): previously
`HMAC-SHA256(session_key, nonce)` only, which left `session_id`, `kid`,
`protocol` and the response's own declared algorithm fields
(`encryption`, `hmac`, `key_derivation`) unauthenticated — a party able
to tamper with the handshake response in transit could rewrite any of
them without invalidating the proof. Applies identically to the
standard and PQC handshake flows. Breaking wire change: client and
server must upgrade together (`stls_mcp`/`stls_a2a` bump their
`stls_core` floor accordingly in this same release).

### Security

- **Handshake proof now binds `session_id`, `kid`, `protocol` and the
  declared algorithm fields, not just the nonce** — tampering with any
  of them in transit now invalidates the proof. Computed via the new
  `compute_handshake_proof()` (`stls_core_crypto.py`), shared verbatim
  by `stls_core_handshake.py` and `stls_core_handshake_pqc.py`, on both
  the server and client side.
- **Dedicated proof key**: the proof's HMAC key is now
  `HKDF-Expand(session_key, info=HKDF_INFO_PROOF)` — a new domain
  separator (`stls-proof-sha256`) — never the raw `session_key`
  directly, mirroring the derivation already used for the AES/HMAC
  transport keys.

### Added

- **`HKDF_INFO_PROOF`** constant (`stls_core_constants.py`).
- **`compute_handshake_proof()`** (`stls_core_crypto.py`) — HMAC-SHA256,
  keyed by the dedicated proof key, over a length-prefixed,
  self-delimiting concatenation of
  `session_id‖kid‖protocol‖encryption‖hmac‖key_derivation‖nonce` (same
  self-delimiting technique as `_build_aad()`).

### Changed

- `HandshakeResponse`/`PQCHandshakeResponse` are now built with
  `proof=""` first, then the proof is computed over the response's own
  fields — a structural guarantee that the proof always covers exactly
  what's returned, not a separately-maintained copy of the same values.

---

## [0.1.8] — 2026-11-13

Encrypts the Redis-backed caches at rest and stops persisting raw key
material in them (issue #20). Two complementary changes, both opt-in /
additive — no behavior change for existing deployments that don't set
the new env var.

### Added

- **`StlsTransport.derive_keys()` / `StlsTransport.from_derived_keys()`**
  — expose the HKDF key derivation `__init__` already did internally,
  so a caller can derive the AES/HMAC keys once, discard the raw
  `session_key`, and reconstruct the transport later from the derived
  keys alone. Purely additive — the existing constructor and all
  current call sites are unchanged.
- **`stls_core_atrest.AtRestCipher`** — a small AES-256-GCM
  envelope-encryption helper (HKDF-derives its working key from a
  locally-held wrapping key, domain-separated by a label), used to seal
  a value before `SET` and open it after `GET`, independent of Redis's
  own at-rest settings.
- **`STLS_CORE_ATREST_KEY`** environment variable — base64-encoded
  32-byte wrapping key (KEK), shared by `RedisSessionCache` and
  `RedisArqitKeyStore`. Unset (default): both fall back to storing
  their payload in the clear, as before this existed — a warning is
  logged once per instance. Set: the payload is additionally
  AES-256-GCM-sealed.

### Changed

- **`RedisSessionCache`** no longer stores the raw `session_key` at
  all, with or without a KEK: `put()` now derives the AES/HMAC keys via
  `StlsTransport.derive_keys()` and persists only those; `get()`
  reconstructs via `StlsTransport.from_derived_keys()`. Redis JSON
  schema changed accordingly (`session_key` field replaced by
  `enc_aes_key`/`dec_aes_key`/`enc_hmac_key`/`dec_hmac_key`) — old
  entries already in Redis simply age out via their existing TTL, no
  migration step needed.
- **`RedisArqitKeyStore`** seals `key_data` with `AtRestCipher` before
  `SET` and opens it after `GET` when `STLS_CORE_ATREST_KEY` is set;
  unchanged (plaintext bytes) when it isn't.

### Rollout & known limitations

- **Mixed-version rollout**: unlike 0.1.6 (whose note here said "no
  impact on data at rest: cached sessions store the raw `session_key`"
  — no longer true as of this release), the Redis JSON schema itself
  changed. During a multi-replica rolling deploy, an old-code replica
  reading a new-code replica's entry (or vice versa) hits a missing/
  unexpected field, caught by the existing deserialization error
  handling in `get()`, and is treated as a cache miss — same fail-safe
  path already used for TTL/max-age expiry and corrupted entries. No
  crash, no manual Redis flush needed; the affected session just
  re-handshakes.
- **No KEK rotation/versioning**: `STLS_CORE_ATREST_KEY` is a single
  static key — rotating it makes every existing Redis entry fail
  `open()` (caught, same fail-safe cache-miss path as above) until it
  ages out via TTL. There is no key-ID/versioning scheme to decrypt
  under the old KEK while encrypting under the new one.

---

## [0.1.7] — 2026-11-13

Adds the server-authoritative absolute key-rotation check to
`SessionCacheBase` (issue #6, first increment: the shared server-side
check only — client-side retry for stls-mcp and the proactive SSE/
`arqit_py` scheduler piece are separate, later increments). Additive —
no existing caller needed to change; disabled by default.

### Added

- **`SESSION_KEY_MAX_AGE_SECONDS`** environment variable, both
  `InMemorySessionCache` and `RedisSessionCache`. Unset or `<=0`
  (default): no behavior change — only the existing idle TTL applies.
  `>0`: `get()` also expires a session once its AGE since creation
  (not since last access) exceeds this value, on top of, not instead
  of, the idle TTL. Server-side only, never client-settable — the
  server is the trust boundary.
  - `InMemorySessionCache`: `created_at` (new, `time.monotonic()`-based)
    is tracked per entry, set once at first insertion and never
    refreshed by `get()`/an update `put()` — unlike the sliding
    `last_access`.
  - `RedisSessionCache`: reuses the `created_at` field already written
    into every session's JSON payload (previously serialized but never
    read back). Because every instance in a multi-replica deployment
    reads the same shared Redis record, the expiry decision is
    consistent across instances with no new coordination — verified by
    a dedicated test (two independent `RedisSessionCache` objects on
    the same Redis, no lock between them, same expiry outcome).
  - Both backends: an expired-by-max-age session is deleted immediately
    and treated exactly like "not found" — the same path already used
    for idle-TTL expiry, so the existing `stls-a2a` invalidate+retry-once
    picks it up transparently with no changes on that side.

### Known gap carried forward unchanged

- Client-side retry-on-expiry only exists in `stls-a2a`
  (`stls_a2a_secure_remote.py`). `stls-mcp` (Python and Node) still has
  no retry on session expiry at all — next increment of issue #6, not
  part of this one.

## [0.1.6] — 2026-11-12

Hardens `StlsTransport` (issues #10, #12) and extends its correctness
test coverage (#11). Additive — no existing caller (stls-a2a, stls-mcp,
or stls-core's own session/handshake code) needed to change.

### Added

- **`StlsTransport(..., direction="c2s" | "s2c")`** — optional parameter
  deriving four independent keys (AES+HMAC per direction) via four new
  HKDF info labels (`HKDF_INFO_{AES,HMAC}_{C2S,S2C}`), instead of the
  single shared key pair. The two peers of a session agree on their
  direction out of band (no handshake negotiation). Default is still
  `direction=None`: one shared key pair for both directions, identical
  to the previous behavior. Intended for the upcoming NaaS federation
  PoC, where two peer nodes label their own transport directions —
  not needed by the existing A2A/MCP request/response flows.

### Changed

- `encrypt()`/`decrypt()` now bind `version` and `session_id` into the
  envelope's integrity: both are fed as AES-GCM additional authenticated
  data (AAD), and the outer HMAC now covers `AAD ‖ IV ‖ ciphertext ‖ tag`
  (previously `IV ‖ ciphertext ‖ tag` only — `version`/`session_id`
  were not authenticated at all). `decrypt()` also now explicitly
  rejects an unexpected `version`. This changes `tag`/`mac` for every
  envelope, including the default (direction-less) mode — `ciphertext`
  bytes are unchanged, but **old and new code can't interoperate**
  (both sides of a session need the same `stls-core` version). No
  impact on data at rest: cached sessions store the raw `session_key`,
  never ciphertext.

## [0.1.5] — 2026-11-12

Restricts the package's public API surface (issue #5): nothing exported
from `stls_core` hands back raw session-key bytes anymore.

### Added

- **`establish_session()`/`resolve_transport()`** (`stls_core_session_establish.py`)
  — the public replacement for the old "`KeySessionResolver.resolve()`
  then feed `session_key_data` into `perform_client_handshake()`"
  two-step dance. `establish_session()` resolves the key (or, for
  `pqc`, runs the KEM handshake) AND performs the STLS handshake in one
  call; `resolve_transport()` resolves and builds the `StlsTransport`
  with NO handshake (for stls-a2a's base/arqit_py path, whose wire
  protocol has none). Neither ever returns the raw key.
- **`perform_client_handshake()`/`perform_pqc_client_handshake()`/
  `StlsHandshakeFailed`** moved here from `python/stls-mcp`'s
  `stls_mcp_transport.py` (generic STLS-protocol handshake, no
  MCP-specific knowledge) — `establish_session()` is built on them.
  `python/stls-mcp` now re-exports all three unchanged; its own public
  API is unaffected. `httpx` moves from `[dev]`-only to a real runtime
  dependency as a consequence.
- **`KeySessionProviderPQC.derive_client_key()`/`destroy_private_key_material()`**
  (`providers/stls_core_providers_pqc.py`) — the ephemeral
  X25519/ML-KEM-768 KEM private key bytes, previously exposed via
  public `x25519_private_key_bytes`/`mlkem_secret_key_bytes`
  properties, are now private attributes; these two methods are the
  only way to use them from outside the class.

### Removed

- **`KeySessionResolver`** is no longer exported from the `stls_core`
  package (`__init__.py`) — `resolve()` handed back raw key material,
  exactly what this issue closes off. The class itself is unchanged and
  still used internally, by `establish_session()`/`resolve_transport()`.

### Fixed

- `__version__` in `__init__.py` was hardcoded at `"0.1.2"`, out of sync
  with `pyproject.toml`'s version since 0.1.3 — now kept aligned.

---

## [0.1.4] — 2026-11-11

Security hardening of the Arqit sidecar's local IPC boundary (issues
#17/#18): the Unix domain socket previously accepted any local
connection with no verification at all.

### Added

- **Local socket authentication (#17)** — `arqit_sidecar.py` now
  requires a shared token (`--token`/`ARQIT_SIDECAR_TOKEN`, no default:
  the process refuses to start without one) presented via a new
  `authenticate` RPC call before any other method is accepted. On
  Linux, also verifies the connecting process's uid via `SO_PEERCRED`
  (falls back to token-only auth with a warning where unavailable).
  The socket file itself is `chmod 0600` after bind, defense-in-depth
  alongside the containing directory's permissions (a deployment
  concern).
- **Proof scope (#18)** — a connection may call `start` only once;
  role/provider/config are frozen for that connection's whole
  lifetime.
- **Pseudonymous connection identity (#18)** — a random per-connection
  id is used in all sidecar logging instead of raw OS-level
  identifiers.
- **`KeySessionProvider.releaseSessionKeyData()` (#18)** — new method
  (default no-op) called by the sidecar on `stop`/disconnect to evict
  a session's raw key from the provider's store. Implemented for
  `pqc` (wires up the previously-unused `PQCKeyStore.remove()`) and
  `arqit_py` (`ArqitKeyStoreBase.remove()`, new). Scoped per store:
  safe and immediate for in-memory stores and `RedisArqitKeyStore`'s
  client role; a documented no-op for the server role, whose Redis
  namespace is deliberately shared across horizontally-scaled
  replicas — eviction there would break that stateless-scaling
  design, not fix anything. The `base` provider's fixed key (a
  module-level constant shared by every connection) is unaffected,
  by design.

---

## [0.1.3] — 2026-11-10

Packaging-only release: no functional changes. Version bump to enable
the first publish to PyPI via Trusted Publishing.

---

## [0.1.2] — 2026-10-18

Performance and cleanup pass on `stls-core`'s hot paths, found during a
code assessment ahead of the package's migration to the `stls-ai` repo.
No wire-format or public API changes; the full unit/e2e suite (including
the PQC tests, with real `liboqs`) and the full Node↔Python
interoperability suite pass unchanged.

### Added (follow-up, 2026-10-23)

- **`KeyProviderArqitPy.create_provider_client()`/`create_provider_server()`
  now accept an `options["config_path"]` override**, taking priority
  over `ARQIT_PY_CLIENT_CONFIG`/`ARQIT_PY_SERVER_CONFIG` when present.
  Previously the device config path was read only from the process
  environment, so a single process could only ever use one `arqit_py`
  device identity for its whole lifetime. No change to the shared
  `KeyProvider` ABC signature (`options: dict` already existed there).
- **`KeySessionProviderFactory.get_session_provider()` gained an
  `options` parameter**, passed straight through to
  `create_provider_client()`/`create_provider_server()` (previously
  always called with `options={}`). Enables callers like `stls-a2a`'s
  `SecureSessionManager(arqit_client_configs=...)` to hold several
  `arqit_py` device configs in one process. Validated against the real
  Arqit cloud for sequential use (one device's session fully
  negotiated before the next starts).

### Fixed (follow-up, 2026-10-23, continued — concurrent `arqit_py` use)

The "concurrent use" question left open immediately above is now
closed: concurrent/parallel `arqit_py` sessions (same device or
different devices, same process) are safe to call, not just untested.
Two distinct, real bugs were found and fixed, both confirmed by direct
reproduction against the real Arqit cloud (see
`python/stls-a2a/README.md`'s "Current Limitations and Notes" and
`sidecar/ARQIT_PEERING_NOTES.md` for the full investigation writeups):

- **`DeviceMetadata`/`AuthenticationClient` singleton race in the Arqit
  SDK — deadlock under concurrent `start()` calls.** The Arqit SDK's
  `DeviceMetadata` is a process-wide singleton and
  `AuthenticationClient.__mutex` is a class-level lock shared by every
  instance in the process, with no `try`/`finally` around the critical
  section it guards — an unrelated exception during one `start()`
  call's critical section leaks that lock permanently, deadlocking
  every subsequent `start()` call in the process forever. **Fixed**:
  new module-level `_ARQIT_PY_START_LOCK` (`threading.Lock`) in
  `providers/stls_core_providers_arqit_py.py` serializes
  `KeyProviderClientArqitPy.start()`/`KeyProviderServerArqitPy.start()`
  process-wide, across *all* devices (not just the same one, since
  `DeviceMetadata` is one global singleton regardless of which
  device's config is passed). Client-side, the lock is held through
  the *entire* negotiation (joins the negotiation thread, capped at
  30s) — serializing only authentication wasn't sufficient on its own,
  since letting a second session authenticate while a first session's
  negotiation was still connecting broke the socket bilocation
  handshake outright (`ConnectionRefusedError`/`PeerUnableToConnectException`).
  This makes `arqit_py` session establishment fully serial
  process-wide (a throughput cost, not a correctness one) until Arqit
  fixes their own SDK's locking.
- **`KeySessionProviderArqitPy.getSessionKeyIdentifier()`: unprotected
  `_delivered_key_ids` mutation, plus a plain-FIFO resolution that
  assumes handshake requests arrive in the same order their
  negotiations completed.** On a long-running SERVER-role instance
  shared by every incoming handshake for the process's lifetime,
  concurrent handshakes now genuinely race (only possible *after* the
  fix above stopped them from deadlocking first). Two fixes:
  1. a new `self._key_lock` (`asyncio.Lock`) serializes the
     wait-then-claim-then-add sequence per instance, closing a data
     race on the `_delivered_key_ids` set itself.
  2. **New optional `hint_kid` parameter on `getSessionKeyIdentifier()`**
     (also added to the `KeySessionProvider` ABC and to `Base`/`PQC`,
     which both just ignore it) — when given, resolves that EXACT
     already-delivered key directly (polls `key_store.get(hint_kid)`)
     instead of "whichever key arrived and hasn't been claimed yet",
     which has no way to stay correct once multiple negotiations can
     finish before their matching handshake request is processed.
     `stls_core_handshake.py`'s `HandshakeRequest` gained a matching
     optional `kid` field, populated by the client with its own
     already-resolved kid and passed through by `perform_handshake()`
     as the hint. Purely additive, not a trust boundary: the HMAC
     proof-of-possession check still enforces actual key possession
     regardless of which kid the server looked up by.

Also found, in the course of building the reproduction above: an
ordering bug in the first version of the `_ARQIT_PY_START_LOCK` fix
itself — building the session object (which snapshots
`key_store.startup_seen_keys()`) *after* joining the negotiation
thread wrongly absorbed that same negotiation's own freshly-delivered
keys as "already seen" (only visible with a Redis-backed key store;
the in-memory store has no persistence to snapshot anything stale
from). Fixed by moving that construction *before* starting the
negotiation thread, restoring the original snapshot timing while
keeping the full-negotiation lock scope.

### Changed (follow-up, 2026-10-19)

- **Finished translating docstrings, comments and log/error strings from
  Italian to English** across `auth/stls_core_auth_manager.py`,
  `auth/stls_core_auth_store.py`, `providers/stls_core_providers_arqit_py.py`,
  `providers/stls_core_providers_factory.py`,
  `providers/stls_core_providers_keystore.py`,
  `providers/stls_core_providers_pqc.py`, `stls_core_handshake.py` and
  `stls_core_handshake_pqc.py`. These 8 files were missed by the
  original translation pass even though it was recorded as complete:
  most of the Italian text left behind was in `logger.info/debug/warning`
  calls and exception messages rather than docstrings, which a
  docstring-focused review had skipped over. No code logic changed,
  only string literals.

### Fixed

- **`stls_core_handshake.py`: a new `ThreadPoolExecutor` was created and
  torn down on every single handshake** (`_resolve_blocking()`, used to
  resolve the `arqit_py` provider's blocking `.get()` call) — real
  thread-creation overhead on the most frequent code path of the
  `arqit_py` provider. Now reuses asyncio's default executor
  (`loop.run_in_executor(None, ...)`) instead of a dedicated one-shot
  pool.
- **`stls_core_providers_keystore.py`: `RedisArqitKeyStore.startup_seen_keys()`
  was defined twice** in the same class — the first definition (a
  trivial `return set()`, with a docstring mislabeling it as the
  `InMemory` implementation) was always silently shadowed by the real
  one below it. Dead code, removed.
- **`stls_core_auth_manager.py`: the fire-and-forget audit task
  (`asyncio.ensure_future(self._emit_audit(audit))`) kept no reference**
  to the created `Task`, relying only on the event loop's internal
  bookkeeping — a known asyncio footgun (a task with no other strong
  reference can in principle be garbage-collected before it's
  scheduled). `ApiKeyManager` now holds a `set()` of in-flight audit
  tasks, discarding each one via `add_done_callback` on completion.

### Changed

- **`stls_core_crypto.py`: `StlsTransport._constant_time_equal` reimplemented
  a constant-time byte comparison by hand** (a pure-Python XOR loop)
  instead of using `hmac.compare_digest`, already used elsewhere in this
  same package (`stls_core_handshake.py`, `auth/stls_core_auth_models.py`)
  and in the Node port (`timingSafeEqual`). Replaced with
  `hmac.compare_digest` — faster (C implementation) and consistent with
  the rest of the codebase.
- **`stls_core_crypto.py`: dropped `cryptography.hazmat.backends.default_backend()`**
  from `StlsTransport` (`Cipher`, `HMAC`, `HKDFExpand`) — legacy/optional
  in `cryptography>=46.0.5` (the package's declared minimum version),
  one fewer object instantiated per `StlsTransport` and per
  encrypt/decrypt call.

### Operational notes

- **`__init__.py`'s `__version__` had drifted to `"0.1.0"`** while
  `pyproject.toml` already declared `0.1.1` — fixed as part of this
  version bump; both now read `0.1.2`.

### Fixed — `KeyProviderServerArqitPy.stop()` never actually released the receiver's listening socket

Surfaced while chasing down `test_arqit_py_real_peering.py` failures
against the real Arqit cloud. Two distinct, real bugs, neither of
them "cloud flakiness":

- **`_listen()`'s idle loop runs AFTER `listen_for_key_negotiation()`
  returns, not instead of it** — the SDK keeps the real listener alive
  internally; our idle loop (checking `_is_cancel_ref`) only governs
  when our own daemon thread's function returns, with no effect on the
  SDK's own socket. `stop()` set the cancel flag and returned, but
  **never called anything on the SDK's own receiver object** — the
  listening socket stayed bound for the rest of the process. Harmless
  when the provider runs in its own OS process (killing the process
  releases the socket regardless, which is why
  `test_two_separate_processes_succeeds` and
  `test_n_sequential_clients_against_one_server_succeeds` never showed
  this), but fatal for `test_same_process_reproduces_401`, the one
  caller that starts/stops the provider in-process and then needs the
  same port free again — it reliably hit `Address already in use`
  forever, no timeout long enough would have fixed it. Fixed by storing
  the SDK's receiver object (`SocketClientReceiver`/`MqttClientReceiver`,
  both expose the same `end_key_negotiation()`) and calling it from
  `stop()`, which actually `shutdown()`s and `close()`s the listening
  socket.
- **`KeyProviderServerArqitPy.start()` returns as soon as its listener
  thread is *launched*, not when the socket is actually bound and
  `listen()`ing** — the real `bind()`/`listen()` happens inside that
  background thread. The test harness's own "SERVER_READY" readiness
  signal was printed right after `start()` returned, before the socket
  was necessarily live, so the CLIENT role (a separate process) could
  race ahead and get a genuine `ConnectionRefusedError`. Not a library
  bug — `tests/_arqit_py_real_e2e_server_role.py` now actively
  connect-polls the receiver's own port before reporting ready.
- **`_wait_port_free()`'s 10–15s timeouts were simply too short**:
  Linux's TCP TIME_WAIT for a real, closed connection is a fixed ~60s
  (2×MSL), not configurable from the probing side. Bumped the default
  to 65s.

Verified: all 3 tests in `test_arqit_py_real_peering.py` pass together
against the real Arqit cloud (previously 1/3, with the other 2 failing
on teardown/connection races, not on the actual key agreement or
handshake logic). Full local suite unaffected (250 passed, 1 skipped).

---

## [0.1.1] — 2026-07-31

### Added

- **`AuthConfig`** (`stls_core_auth_models.py`) — lightweight static
  validation for authorization, with no loader/Redis/refresh:
  `bearer_tokens`, `api_keys`, timing-safe via `constant_time_equal()`.
  Originally a local class in `stls-a2a` (a pydantic `BaseModel`), moved
  here to actually be shared with `stls-mcp` — previously an almost
  identical copy existed there. Converted to a pure stdlib `@dataclass`,
  consistent with `KeyRecord`/`AuditEntry` in the same module (which
  explicitly declares "no external dependencies" — introducing pydantic
  just for this class would have violated that principle). Identical
  behavior to the original pydantic version; the only observable change:
  the default for `realm` changes from `"A2A Agent"` (specific to the
  old context) to `"STLS"` (generic) — no existing call site relied on
  the previous default. `stls-a2a` and `stls-mcp` re-import it with one
  line, with unchanged usage for anyone who already used it
  (`AuthConfig(api_keys={...})` continues to work identically).

- **`[postgres]` extra** — `asyncpg>=0.31.0` isolated into its own
  dedicated extra for `ApiKeyManager`'s `AUTH_LOADER_BACKEND=postgres`
  backend.

### Fixed

- **`asyncpg` was living, undocumented, inside the `[redis]` extra** —
  conceptually wrong bundling: the session/key cache (Redis) and the key
  data source (Postgres) are two independent backends, there's no reason
  installing one should pull in the other. Discovered when `stls-mcp`
  declared its own `[postgres]` extra as a pass-through to
  `stls_core[postgres]` — an extra that simply didn't exist (`uv`
  reported it explicitly: *"does not have an extra named postgres"*),
  leaving `PostgresLoader.load_all()` fail silently at runtime (lazy
  import of `asyncpg`, never at module level) instead of at install
  time. `[redis]` now contains only `redis>=7.4.0`.

### Operational notes

- **Editable install not rebuilt after local changes** — observed that
  `uv pip install -e ".[extra]"` may not regenerate the package
  installed in `site-packages` if the version number in
  `pyproject.toml` doesn't change, even when the sources have been
  modified (e.g. adding `AuthConfig` to `stls_core_auth_models.py` was
  not picked up by `stls-a2a`/`stls-mcp` until
  `--reinstall-package stls_core` was forced). Not specific to this
  change, but the first time it manifested concretely enough to
  document here: if you touch `stls-core` and downstream packages don't
  see the change, this is the first suspect, not a bug in the code.
- **Minimal, declared breaking change**: anyone installing `[redis]`
  expecting `asyncpg` to come along (the pre-fix behavior) must now
  request both explicitly: `uv pip install -e ".[redis,postgres]"`.

---

## [0.1.0] — 2026-06-26

Initial release.

`stls-core` is born as an extraction of the protocol-agnostic layer
(cryptography, sessions, handshake, key providers, API key
authentication) previously duplicated inside `stls-a2a`, so it can also
be shared by `stls-mcp` (STLS extension of the Model Context Protocol).
No previous version: this is the starting point of the package as an
independent unit.

### Added

- **`StlsTransport`** (`stls_core_crypto.py`) — protocol-agnostic
  symmetric cryptography: AES-256-GCM for confidentiality/authentication,
  an additional HMAC-SHA256 over the whole envelope, HKDF-Expand to
  derive distinct AES and HMAC keys from the session key (domain
  separation via the info labels `"stls-aes-256-gcm"` /
  `"stls-hmac-sha256"`). Exposes `encrypt`/`decrypt` over raw bytes and
  `encrypt_json`/`decrypt_json` as helpers for JSON-serializable
  payloads. `StlsEnvelope` with the 6 canonical fields (`version`,
  `session_id`, `iv`, `ciphertext`, `tag`, `mac`) — wire format identical
  to the one already in use in `stls-a2a` before the extraction, for
  zero breaking changes on existing clients.

- **`SessionCache`** (`stls_core_session.py`) — session cache with two
  interchangeable backends:
  - `InMemorySessionCache` — in-memory LRU+TTL, zero external
    dependencies. Configurable via `STLS_SESSION_CACHE_MAX` (default
    256) and `STLS_SESSION_TTL` (default 3600s). Default for
    development and single-instance deployments.
  - `RedisSessionCache` — Redis-backed for multi-instance deployments
    (Cloud Run, scale-out). Sliding TTL renewed on every `get()` via
    `GETEX`. Requires the `[redis]` extra. Key namespace `stls:sc:*`
    kept separate from the Arqit keystore (`stls:ks:*`) — no collision.
  - `SessionCacheFactory` — selects the backend from
    `SESSION_CACHE_BACKEND` (`memory` default | `redis`).
  - `StlsSession` as the dataclass for a single record.

- **Proof-of-key-possession handshake** (`stls_core_handshake.py`) — a
  completely new design compared to `stls-a2a`'s previous "lazy" scheme
  (client-generated session_id, embedded in the encrypted envelope):
  `HandshakeRequest` (`client_id`, `nonce`, `protocol`) sent by the
  client to `POST /stls/handshake`; the server generates its own
  `session_id` (uuid4, not enumerable or controllable by the client) and
  computes `proof = HMAC-SHA256(session_key, nonce)`, returning it in
  `HandshakeResponse` together with `kid`. The client verifies the proof
  with `verify_handshake_proof()` — proving mutual possession of the
  same key without any cryptographic material ever crossing the wire.
  `perform_handshake()` as the server-side entry point, automatically
  registering the resulting session in the shared `SessionCache`.

- **Key providers** (`providers/`):
  - `stls_core_providers_base.py` — common ABCs (`KeyProvider`,
    `KeyProviderClient`, `KeyProviderServer`, `KeySessionProvider`) and
    `KeySessionProviderBase`, the `base` provider with a fixed key for
    development/test/CI (`_BASE_KEY_DATA`, `_BASE_KEY_ID`).
  - `stls_core_providers_arqit_py.py` — `KeyProviderArqitPy` and
    `KeySessionProviderArqitPy`, integration with Arqit SKA-Platform™ via
    the native Python SDK (`uk.arqit.device.*`), **with no JVM/JPype
    dependency**. Supports the CLIENT (initiator) and SERVER (receiver)
    roles, TCP socket or MQTT transport (`ARQIT_PY_TRANSPORT`). Peering
    runs in a dedicated daemon thread so it doesn't block the asyncio
    event loop. `getSessionKeyIdentifier()` is async with a configurable
    timeout (default 30s) while waiting for the Bilocation Key.
  - `stls_core_providers_pqc.py` — **Hybrid X25519 + ML-KEM-768 PQC
    provider (NIST FIPS 203, formerly Kyber)**. Quantum-safe with no
    dependency on external services (Arqit not required). Implemented
    with `liboqs-python` for ML-KEM-768 and `pyca/cryptography` for
    X25519 (already a base dependency of stls-core). Architecture:
    `PQCKeyStore` (thread-safe dict for keys derived via the KEM),
    `KeySessionProviderPQC` (with server-side `inject_key()`),
    `KeyProviderClientPQC` (generates the X25519 + ML-KEM-768 keypairs
    on `start()`, zeroes the private keys on `stop()`),
    `KeyProviderServerPQC` (no-op `start()` — no external peering
    needed), `KeyProviderPQC` (factory). Cryptographic primitives
    exposed as public functions: `mlkem_generate_keypair()`,
    `mlkem_encap()`, `mlkem_decap()`, `x25519_generate_keypair()`,
    `x25519_exchange()`, `derive_hybrid_key()`. Optional dependency via
    the `[pqc]` extra.
  - `stls_core_providers_factory.py` — `KeyProviderFactory` and
    `KeySessionProviderFactory` (singletons). The `simple` and `arqit`
    providers (JVM-based, present in the previous `stls-a2a`
    implementation) **were not ported**: only `base`, `arqit_py` and
    `pqc` are supported.

- **PQC handshake** (`stls_core_handshake_pqc.py`) — a dedicated
  endpoint `POST /stls/pqc/handshake` with an extended wire format
  compared to the standard handshake. `PQCHandshakeRequest` adds the
  client's X25519 and ML-KEM-768 public keys; `PQCHandshakeResponse`
  includes the server's X25519 public key and the ML-KEM-768
  ciphertext. Server flow: generate an X25519 keypair → X25519 DH with
  the client's public key → ML-KEM encapsulation with the client's
  ML-KEM public key → full HKDF-SHA256 (IKM = x25519_secret ‖
  mlkem_secret, salt = nonce) → 32-byte session_key → proof =
  HMAC-SHA256(session_key, nonce) → `session_cache.put(session_id, kid,
  session_key)`. Client side: `derive_session_key_client()` (X25519 DH +
  ML-KEM decap + identical HKDF → same session_key) +
  `verify_pqc_handshake_proof()`. The PQC `kid` is a server-side
  generated UUID for every handshake — fresh and not reusable. No key
  material travels in either direction; only public keys and the KEM
  ciphertext (safe in cleartext by ML-KEM's design).

- **`HANDSHAKE_PQC_PATH` constant** (`stls_core_constants.py`) —
  `"/stls/pqc/handshake"`. `KEY_PROVIDER_NAME` updated to accept three
  values: `"base"` | `"arqit_py"` | `"pqc"`.

- **`[pqc]` extra** (`pyproject.toml`) — optional dependency on
  `liboqs-python`. **Version alignment note**: the Python wrapper's
  version must match the system's `liboqs` C library. A mismatch causes
  an `AttributeError` at import time (e.g. `liboqs-python 0.15.0` +
  `liboqs C 0.11.0` → `OQS_SIG_supports_ctx_str` not found). PyPI only
  hosts the most recent versions (0.14.1, 0.15.0); if the system has an
  older C library, `liboqs` must be built from source at the matching
  tag with `BUILD_SHARED_LIBS=ON`. Robust guard in `_check_liboqs()`:
  catches `ImportError`, `AttributeError` and `OSError` with an explicit
  diagnostic message about the fix.

- **API key authentication system** (`auth/`) — a near-verbatim port of
  the 5-module system already existing in `stls-a2a`, with only import
  path updates:
  - `stls_core_auth_models.py` — `KeyRecord` (key_id=SHA256, client_id,
    scopes, endpoints, expires_at, metadata), `AuditEntry`,
    `ValidationResult`, `hash_key()`, `generate_api_key()`.
  - `stls_core_auth_loaders.py` — the `ApiKeyLoader` ABC and three
    implementations: `StaticLoader` (in-memory, equivalent to the
    previous `AuthConfig`), `FileLoader` (YAML/JSON), `PostgresLoader`
    (asyncpg).
  - `stls_core_auth_store.py` — `RedisKeyCache`, with a lazy import of
    `redis` (never touched if `AUTH_LOADER_BACKEND=static`).
  - `stls_core_auth_manager.py` — `ApiKeyManager`, `ApiKeyManagerGroup`,
    `BackgroundRefresher` (asyncio), `default_audit_hook()`.

- **Extraction and fix of `resolve_if_awaitable`** — during the
  extraction from `stls-a2a`, the public helper for normalizing
  awaitable provider results (coroutines, Java-future-like objects with
  `.get()`, or direct values) had been renamed to the private method
  `_resolve()` on `KeySessionProviderFactory`. Bug discovered by a real
  test against live Arqit SKA-Platform™ (`task_test.py` in `stls-a2a`,
  device peering authenticated successfully, then an immediate crash on
  `AttributeError: 'KeySessionProviderFactory' object has no attribute
  'resolve_if_awaitable'`). Fix: restored as a public `@staticmethod`;
  `_resolve` kept as an internal alias for calls from
  `get_session_provider()`.

- **`pyproject.toml`** — minimal base dependencies (`cryptography`,
  `pydantic`, `python-dotenv`); extras `[redis]` (`redis`, `asyncpg`,
  optional and lazily imported), `[arqit_py]` (7 proprietary Arqit
  SKA-Platform™ wheels via `--find-links`, not redistributable), `[pqc]`
  (`liboqs-python`, optional), `[dev]` (`pytest`, `pytest-asyncio`,
  `pytest-cov`, plus `fastapi`/`uvicorn`/`httpx` needed only for the E2E
  test).

- **`.env.example`** — 6 sections: Key Provider, Arqit, Session Cache,
  Auth, Redis (optional), PostgreSQL.

- **`README.md`** — complete documentation: the package's motivation,
  features, installation with the 5 extra profiles, configuration,
  structure, usage examples (direct crypto, standard handshake, PQC
  handshake, key providers), security guarantees, test instructions.

### Changed

- **Redis made fully optional** — moved from a base dependency to the
  `[redis]` extra; the import in `RedisKeyCache.initialize()` was
  already lazy, now the declared dependency reflects that too.

### Fixed

- **`KeySessionProviderArqitPy` not reusable across multiple handshake
  rounds on the same instance** — a bug relevant to any long-running
  server using the `arqit_py` provider (discovered during development
  of `stls-mcp`, where a single server process serves multiple
  handshakes over its lifetime).

  **Symptom**: the first handshake on an `arqit_py` server works
  correctly; a second handshake (same server process, a new or
  reconnected client) would fail with a timeout
  (`getSessionKeyIdentifier()` blocked for 30s) or, worse, with
  `StlsHandshakeFailed: Proof of possession invalid` — the server
  signed the proof with an old key while the client held the new one
  just negotiated by its own peering.

  **Root cause**: `KeyProviderServerArqitPy.createProviderSession()`
  always returns the same `KeySessionProviderArqitPy` instance for the
  entire lifetime of the process (correct — it's the right design for a
  long-running server). But `getSessionKeyIdentifier()` pinned
  `self._session_key_identifier` on the **first** call and kept reusing
  it forever — every subsequent call received the same kid from the
  very first handshake, never a new one, even when peering had in the
  meantime negotiated completely different keys with a different
  client (or the same client reconnected). `_ArqitPyKeyStore.wait_for_key()`
  made the problem worse by always returning the latest key already in
  the store without distinguishing "already seen" from "new".

  **Fix**: added `_ArqitPyKeyStore.wait_for_new_key(seen_key_ids,
  timeout)`, which explicitly blocks until a key NOT in `seen_key_ids`
  arrives. Rewrote `KeySessionProviderArqitPy`: introduced
  `_pinned_key_identifier` (set ONLY by an explicit call to
  `setSessionKeyIdentifier()`, used on the CLIENT side to pin a
  session known in advance — unchanged behavior, stable across
  repeated calls) and `_delivered_key_ids` (the set of all kids already
  automatically delivered by this instance, used to always request a
  new key on subsequent calls). The fallback in `getSessionKeyData()`
  for `stls-a2a`'s lazy flow (lookup by STLS `session_id` instead of
  the Arqit kid) was preserved but made dynamic: it now always resolves
  to the last auto-resolved kid (`_last_resolved_key_identifier`), no
  longer to a permanently pinned value.

  **Validated**: multiple rounds (3+) on the same provider instance,
  each correctly resolving its own new key; explicit client-side
  pinning stable across repeated calls; `stls-a2a` backward-compatibility
  fallback working. Also confirmed end-to-end on real Arqit
  SKA-Platform™ infrastructure via `stls-mcp`: server restarted only
  once, client launched repeatedly and succeeding on subsequent rounds
  with no need to restart the server.

### Security

- **The new handshake scheme's design rationale, stated explicitly**:
  the previous "lazy" scheme (session_id chosen and sent by the client,
  embedded in the first encrypted envelope) was evaluated and judged
  insufficient — no proof-of-key-possession, an untrusted session_id
  because it was controlled by the client. The HMAC challenge/response
  scheme introduced here requires client and server to mutually prove
  possession of the same key before the session is considered
  established, with a server-generated session_id (uuid4, not
  enumerable). Authentication of the client itself (i.e.: who is allowed
  to start a handshake) remains delegated to the Arqit SKA-Platform™
  layer (device-level peering) when using the `arqit_py` provider; the
  `base` provider provides no authentication at all and should be
  considered strictly for development, testing and CI — a limitation
  explicitly documented in the README.

- **Hybrid security property of the PQC provider**: the final
  session_key depends on both components — X25519 and ML-KEM-768.
  Breaking only one of the two is not enough: both must be broken
  simultaneously to compromise the session_key. Specifically:
  - If a quantum computer broke X25519 (Shor's algorithm on an elliptic
    curve), ML-KEM-768 (lattice-based, resistant to both Shor and
    Grover) still protects it.
  - If ML-KEM-768 had an unknown vulnerability, X25519 still protects
    against classical adversaries.
  This is the same strategy adopted by TLS 1.3 with `X25519MLKEM768`
  (note: this project's cloudflared log shows exactly `X25519MLKEM768`
  as the cipher preference, consistent with stls-core's design).

  Quantum-safety comes from the lattice-based algorithm, not from the
  "quantum quality" of the entropy: `os.urandom()` via the kernel's
  CSPRNG (ChaCha20 on Linux) provides 256 bits of entropy, sufficient
  for NIST Level 3 (security equivalent to AES-192). Hardware QRNG is a
  future upgrade that can be injected via HKDF-Extract as an external
  salt with no interface changes.

### Validated

- **74 unit tests** (`tests/test_stls_core_crypto.py`,
  `test_stls_core_session.py`, `test_stls_core_handshake.py`,
  `test_stls_core_providers.py`, `test_stls_core_auth.py`) — all passed
  in a real run.
- **7 E2E tests** (`tests/test_e2e_client_server.py`) — a real FastAPI
  server in a thread + a real httpx client, covering handshake,
  encrypt/decrypt round-trip, tampering detection, isolation between
  sessions. Only the `base` provider, no external dependency required.
- **80 PQC tests** (`tests/test_pqc.py`) — 9 classes: `TestPQCKeyStore`,
  `TestX25519`, `TestDeriveHybridKey`, `TestMLKEM`,
  `TestKeySessionProviderPQC`, `TestKeyProviderLifecycle`,
  `TestPQCHandshakeModels`, `TestPerformPQCHandshake`, `TestRoundTrip`.
  Tests that require `liboqs-python` are marked with `@requires_liboqs`
  and automatically skipped if the library is unavailable or
  incompatible with the system's C library (a guard catching
  `ImportError`, `AttributeError` and `OSError`). With `liboqs-python
  0.15.0` + `liboqs C 0.15.0` built from source: 80/80 passed. Without
  liboqs: 45/80 (only the non-PQC providers and handshake).
- **Build verified**: `uv build` produces working wheel and sdist;
  installation in a clean venv and a functional smoke test both ran
  successfully.
- **Real Arqit SKA-Platform™ integration** — via `stls-a2a`
  (`task_test.py`) and `stls-mcp` (the Vault example): device
  authentication confirmed, first handshake and multiple consecutive
  rounds on the same server process.
- **PQC provider E2E integration** — via `stls-mcp` (the Vault
  example): `vault_server.py` + `vault_client.py` with
  `KEY_PROVIDER_NAME=pqc`, tools/resources/prompts discovery and full
  calls over `/mcp-stls`. **Note on liboqs alignment**: PyPI only hosts
  `liboqs-python 0.14.1` and `0.15.0`. With the system's `liboqs C
  0.11.0`, it was necessary to build `liboqs 0.15.0` from source (`git
  clone --branch 0.15.0`, `cmake -DBUILD_SHARED_LIBS=ON`, `ninja
  install`, `ldconfig`) to align the versions and eliminate the
  `AttributeError: OQS_SIG_supports_ctx_str`.

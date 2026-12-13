# Changelog

All relevant changes to this package, in reverse chronological order.

## [0.1.15] — 2026-12-13

Issue #84 (performance): caches `fetch_remote_credential_status()`'s
result instead of doing a live HTTP fetch on every single call — a
single delegation-pair presentation already triggered 3 such fetches
per incoming request.

### Added

- **`CachedStatusResolver`** (`stls_id_status_cache.py`): wraps any
  `StatusResolver` with a TTL cache keyed by `(status_list_url, index)`.
  `StatusCacheBase`/`InMemoryStatusCache`/`RedisStatusCache`/
  `StatusCacheFactory` mirror the existing `*_CACHE_BACKEND` convention
  (`STATUS_CACHE_BACKEND=memory|redis`, `STATUS_CACHE_REDIS_URL`,
  `STATUS_CACHE_REDIS_NAMESPACE`, `STATUS_CACHE_TTL`, default 60s) —
  the memory backend is a process-wide singleton, same reasoning as
  `IdentityCredentialCacheFactory`'s (issue #90). TTL is clamped (with
  a logged warning) to stay strictly below `MRI_SECONDS` (300s) —
  caching can never widen the existing revocation-freshness guarantee,
  only avoid a redundant fetch within it.
- **Active eviction on revoke**: `IdentityManager`/`DelegationManager`
  accept an optional `status_cache` — `revoke()` evicts the matching
  entry right after flipping the status-list bit, so a verifier
  sharing that cache (same process with the memory backend, or a
  shared Redis) doesn't keep serving a pre-revocation cache hit for up
  to the full TTL. Optional and `None` by default — a deployment not
  using `CachedStatusResolver` has nothing to evict.
- **`request_presentation_verifier_from_env()`** now wraps its status
  resolver in `CachedStatusResolver` by default, closing the gap this
  issue was filed against.
- `samples/server/sofia-admin`'s `identity_manager`/`operator-b`
  deployments wire the same `StatusCacheFactory.build()` instance into
  both the verifier (`server.py`) and the issuer (`tools_identity.py`'s
  `_deps()`) — same process, so the memory-backend default already
  gives working active eviction with no Redis required.

## [0.1.14] — 2026-12-13

Issue #113 (security): closes the part deferred from #101/0.1.13 —
authenticated status-list freshness. Companion fix in
`node/stls-identity` 0.1.14.

### Fixed

- **A published `StatusListCredential` was never signed, and
  "freshness" meant this process's own fetch-time clock, not anything
  the issuer attested to.** A compromised or spoofed status-list host
  could serve a stale or doctored bitstring and have it trusted at
  face value — the revocation check this entire mechanism exists for
  could be silently defeated. `fetch_status_bit()` and
  `fetch_remote_credential_status()` gain an opt-in `key_resolver`
  parameter (`Callable[[str], Awaitable[Ed25519PublicKey | None]]`):
  when given, the status list is fetched AS a `StatusListCredential`,
  its signature verified before any bit is trusted, and the returned
  freshness timestamp is the credential's own signed `valid_from`
  instead of `datetime.now()`. An unsigned, unknown-signer, wrong-key,
  or tampered-after-signing document is rejected outright. Omitting
  `key_resolver` (the default) keeps the exact pre-#113 behavior, so
  no existing caller breaks.
- **`request_presentation_verifier_from_env()`** now passes a
  `key_resolver` wired to the same trusted Governing Authority key
  already used for `NetworkAuthorityCredential`/`OperationalCredential`
  verification — every caller of this convenience wrapper gets the
  authenticated status-list path by default, no extra configuration.
- **New `stls_id_signing` module**: extracted the RFC 8785 (JCS)
  canonicalize + Ed25519 sign/verify + base58btc-encode primitive,
  previously duplicated almost verbatim in `IdentityManager._sign()`
  and `DelegationManager._sign()`, into one shared
  `sign_credential()`/`sign_credential_payload()`/
  `verify_credential_signature()` implementation — now also the one
  `StatusListCredential` signing uses, mirroring `node/stls-identity`'s
  existing `signing.ts`. Both call sites delegate to it unchanged in
  behavior.
- **Sample bridges** (`samples/server/sofia-admin/server/identity_bridge/`
  and its `operator-b` twin) now sign every `StatusListCredential` they
  publish with the Governing Authority's own key, instead of
  discarding it after bootstrap — the real-world producer side of this
  fix.
- **`fetch_status_bit()`/`fetch_remote_credential_status()`'s
  `key_resolver=None` default was a silent fallback to the
  unauthenticated path** (found by external review, before this
  release ever went out), easy for a caller to land on without
  realizing #113 even applies to them. Reframed in both docstrings as
  the explicit LEGACY, UNAUTHENTICATED path (kept only for backward
  compatibility, never recommended), and every call on that path now
  logs a `logging.WARNING` — no behavior change, the default itself is
  unchanged, but it is no longer silent.

## [0.1.13] — 2026-12-12

Issue #101 (security), parts 1 and 2 (part 3, authenticated status-list
freshness, is tracked as a separate issue).

### Fixed

- **`RequestPresentationVerifier.verify_request()` fetched a
  credential's revocation status BEFORE verifying its issuer
  signature.** A forged (unsigned, or signed with the wrong key)
  credential would still trigger a real HTTP request to whatever URL
  it named in `credentialStatus.statusListCredential` — handing an
  attacker a signature-free way to make this service issue requests to
  a URL of their choosing. Split `Sentinel.verify()` into
  `verify_signature_and_window()` (no fetch) and the existing
  `verify_not_revoked()` (the fetch-dependent part); `verify_request()`
  now calls the former on every credential BEFORE resolving its status,
  for both the plain-identity and delegation branches. A regression
  test proves the status resolver is never invoked for an unsigned
  credential.
- **`fetch_status_bit()`'s status-list URL was fully attacker/issuer
  controlled with no validation (SSRF).** Hardened: only `https` is
  accepted; the host is resolved and every candidate address checked
  against a loopback/RFC1918/link-local/multicast/reserved/cloud-metadata
  blocklist before any connection is attempted; the real connection is
  pinned to the validated address (via `extensions={"sni_hostname":
  ...}` + `Host` header on the literal-IP URL) so a second, independent
  DNS resolution can never return a different, unvalidated address
  (DNS rebinding); redirects are rejected rather than followed; the
  response body is capped at 10 MiB, read via streaming rather than
  buffered whole.

## [0.1.12] — 2026-12-12

Issue #102 (security): closes a real historical-key verification
bypass found via external static-analysis review and independently
verified against the code before being fixed.

### Fixed

- **A revoked Trust Anchor key can no longer be resurrected by lying
  about a credential's signing time.** `proof.created` is never covered
  by a credential's own signature (set only after signing), yet it was
  the sole input used to decide which historical key to check a
  signature against. An attacker holding an old, revoked key could
  therefore sign a credential today, claim `created` was from before
  the revocation, and have it verify — defeating key revocation (#42)
  for the historical-verification fallback path entirely.
  `TrustAnchorEntry` gains a `revocation_reason` field
  (`"rotation" | "compromise"`), now required on every call to
  `revoke_key()`/`revoke_authority()`. A `"compromise"` revocation
  makes `get_key_valid_at()`/`get_key_valid_at_by_verification_method()`
  refuse the key for ANY claimed signing time, including one backdated
  to before the revocation — closing the bypass. `"rotation"` keeps the
  original, narrower behavior (reject only from the revocation instant
  onward), for a key generation retired with no suspicion of
  compromise, where genuinely older signatures should stay verifiable.
  Fail-closed by construction: the lenient, windowed exception is
  granted ONLY when `revocation_reason` is explicitly `"rotation"` —
  any other value, including a legacy `None` left by a row revoked by
  an earlier version of this code (before this field existed), is an
  absolute bar, same as an explicit `"compromise"`. `get_ddl()` now
  also emits `ALTER TABLE ... ADD COLUMN IF NOT EXISTS
  revocation_reason`, so a table created by an earlier version picks
  up the new column on next startup — `CREATE TABLE IF NOT EXISTS`
  alone does nothing to a table that already exists.

## [0.1.11] — 2026-12-11

Issue #98 (security): closes a real holder/credential-subject binding
gap found via external static-analysis review and independently
verified against the code before being fixed.

### Fixed

- **`Sentinel.verify_presentation_proof()` now binds `holder` to both
  the signer and the presented credential's subject.** Previously it
  only proved that SOME trusted/resolvable key signed the presentation
  — it never checked that key belonged to `holder`, nor that `holder`
  matched the credential actually being presented. Since credentials
  are signed public attestations, not secrets, any registered agent
  could attach another agent's validly-issued credential to a
  presentation signed with its own key and be treated as that other
  agent. Two checks were added: `holder` must equal the DID derived
  from `proof.verification_method` (the signer's own DID), and `holder`
  must equal the correct credential's subject — the single identity
  credential's subject for a plain presentation, or the
  `OperationalCredential`'s subject specifically for a delegation
  presentation (the Grantor's own `NetworkAuthorityCredential`,
  bundled alongside it, legitimately has a different subject and must
  not be checked against `holder`).

## [0.1.10] — 2026-12-07

Issue #42 follow-up: closes the "still-open limitation" noted at the end
of 0.1.9's own Fixed section below.

### Added

- **Key ROTATION (issue #42) now resolved automatically, with ZERO
  caller-side wiring** — `identity_challenge_handler_from_env()` and
  every caller of `load_identity_presenter()`/`load_delegation_presenter()`
  stay exactly as simple as before this fix; no lifespan hook, no
  sample-code changes, nothing to call explicitly. `IdentityPresenter`
  (`stls_id_presentation.py`/`presentation.ts`) gained an optional
  `verification_method_id_resolver`/`verificationMethodIdResolver` — an
  async, zero-arg callable resolved LAZILY, exactly once, the first
  time `on_challenge()`/`onChallenge()` actually runs (always from
  inside a real async call — unlike construction time, typically plain
  module import, which has no event loop), then cached for the
  presenter's whole lifetime (re-resolving every challenge would be an
  extra Postgres round trip per outbound A2A call for no benefit,
  since the signing KEY itself stays fixed for the process lifetime
  too). `load_identity_presenter()`/`load_delegation_presenter()`
  (both languages) wire it automatically whenever the caller omits
  `verification_method_id` (the common case) — an explicit value still
  bypasses it entirely, unchanged, for callers that already resolve it
  themselves (e.g. `grantor_agent/tools_delegation.py`'s
  `_get_delegation_manager()`).
- **Same mechanism extended to `DelegationManager`/`load_delegation_manager()`**
  (`stls_id_delegation.py`/`delegation.ts`) — a Grantor agent signs
  Operational Credentials, not VerifiablePresentations, but was
  exposed to the identical staleness. `DelegationManager` gained the
  same optional `verification_method_id_resolver`/
  `verificationMethodIdResolver` constructor parameter, resolved
  lazily exactly once on the first real
  `issue_operational_credential()`/`issueOperationalCredential()`
  call; `load_delegation_manager()`/`loadDelegationManager()` wires it
  automatically whenever `verification_method_id` is omitted, same as
  the presenter side. This closes the gap that previously meant
  `samples/server/sofia-admin/server/grantor_agent/tools_delegation.py`'s
  `_get_delegation_manager()` had to resolve
  `resolve_current_verification_method_id()` eagerly, by hand, before
  the loader call — that file no longer calls it directly at all; the
  loader call alone is now sufficient.
- New `resolve_current_verification_method_id()`/
  `resolveCurrentVerificationMethodId()` (`stls_id_presentation.py`/
  `presentation.ts`): the actual DID-Document lookup
  (`PostgresDIDDocumentStore` + `current_verification_method()`) both
  mechanisms above call internally. Returns `None`/`undefined` —
  logging a warning — if `IDENTITY_PG_DSN` is unset or the agent has
  no DID Document on record, so the caller falls back to the
  `{holder_did}#key-1` default rather than failing outright. No real
  caller needs to invoke it directly anymore.
- Signing-KEY rotation itself (as opposed to the verification_method_id
  label above) still requires a process restart, by design — a
  deliberate, documented asymmetry with #90's credential-reissue fix
  (no restart needed there): see the design-decision comment on issue
  #42 for why (rotating the actual key material live would touch the
  hottest signing path and open a consistency window during rotation).

### Fixed

- `samples/server/sofia-admin/server/identity_manager/server.py`: its
  own `_build_identity_verifier()`/`_populate_coordinator_key()` pair
  pre-populated the coordinator's verification key into `trusted_keys`
  ONCE, at process startup, and never refreshed it — found in
  production during a key-rotation test, this agent kept ACCEPTING the
  coordinator's presentations signed with its OLD, already-rotated-out
  key, while every other caller already on
  `request_presentation_verifier_from_env()` (added in 0.1.8) correctly
  rejected the same stale signature with a 401. Switched to that same
  shared helper for consistency — no more special-casing the
  coordinator's key, no more silent, indefinite trust in a key that's
  since been rotated out. Library-side `request_presentation_verifier_from_env()`
  itself is unchanged (already shipped in 0.1.8); this is a consumer
  fix, included here because it was found and fixed alongside the rest
  of this release's issue #42 work.

## [0.1.9] — 2026-12-05

Issue #90: a credential reissued (or revoked-then-reissued) for an agent
whose `IdentityPresenter` was built once and kept alive for the whole
process — the common case, since `identity_challenge_handler_from_env()`
is typically called once at module-import time — stayed byte-for-byte
stale until the process restarted, even though `on_challenge()` signed a
fresh VerifiablePresentation (fresh nonce, fresh proof) on every single
call. Root-caused in production against `samples/server/sofia-admin`'s
coordinator; the bug was never coordinator-specific — any long-running
caller of `load_identity_presenter()`/`load_delegation_presenter()` had
the identical exposure (`samples/client/sofia-client-secure`'s own
transport included).

### Fixed

- `IdentityPresenter` (`stls_id_presentation.py`/`presentation.ts`): new
  optional `credential_refresh`/`credentialRefresh` constructor
  parameter — a zero-arg callable re-invoked on **every**
  `on_challenge()`/`onChallenge()` call to re-resolve the credential(s)
  to present, instead of signing over a snapshot frozen at construction
  time. Raises/throws if the refresh finds nothing (revoked with
  nothing reissued yet) rather than silently presenting an empty or
  stale VP. `credentials` is now optional — at least one of
  `credentials`/`credential_refresh` is required.
- `load_identity_presenter()`/`load_delegation_presenter()` (and their
  Node equivalents) now build their returned presenter with
  `credential_refresh` wired to re-read, respectively,
  `IdentityCredentialCacheFactory`/`OperationalCredentialCacheFactory`
  on every challenge — mirrors the pattern already proven in production
  by the Grantor agent's own `delegate_to_agent()`
  (`tools_delegation.py`), which already re-fetches its credential
  fresh on every call. `load_delegation_presenter()`'s
  `grantor_identity_credential` is deliberately NOT refreshed (unchanged,
  caller-supplied, by design).
- **`IdentityCredentialCacheFactory`/`OperationalCredentialCacheFactory`
  memory backend is now a process-wide singleton** (both languages):
  previously, `.build()` for `backend=="memory"` returned a brand-new,
  empty store on every call — harmless for the old one-shot read at
  presenter-construction time, but it would have silently defeated the
  live-refresh fix above (every refreshed `.build()` call would see an
  empty store instead of whatever the last `.set()` wrote). The `redis`
  backend already behaved like a shared store for free; this makes
  `memory` behave the same way instead of being a structurally
  different, broken-for-this-use choice. New
  `reset_memory_singleton()`/`resetMemorySingleton()` test-only hooks
  reset it; Python's `tests/conftest.py` now resets both before and
  after every test automatically.
- Key ROTATION (not reissue) remains a separate, still-open limitation
  (issue #42) — `verification_method_id` is still resolved once, not
  refreshed.

## [0.1.8] — 2026-11-28

Issue #80 follow-up: every sub-agent server in `samples/server/sofia-admin`
reachable via `ContextualSecureRemoteA2aAgent` needed the same
`identity_verifier` wiring identity_manager/server.py already had — until
now, each caller hand-rolled ~30-50 lines of `Sentinel`/
`RequestPresentationVerifier`/`PostgresDIDDocumentStore` setup to do it
(identity_manager/server.py, coordinator/server.py).

### Added

- `request_presentation_verifier_from_env()` (`stls_id_request_verifier.py`):
  one-call, environment-driven wiring for stls-a2a's/stls-mcp's
  `identity_verifier` hook — the verifier-side counterpart of the
  pre-existing `identity_challenge_handler_from_env()`. Off by default
  (`REQUIRE_IDENTITY_PRESENTATION=false` → `None`); trusts the Governing
  Authority's own key plus, generically, whichever holder's key is
  published in its own DID Document (`make_did_document_holder_key_resolver()`)
  — no caller-specific key ever needs pre-populating by hand. Raises
  `ValueError` at setup time if enabled without
  `GOVERNING_AUTHORITY_HOST`/`IDENTITY_PG_DSN`.
- Node: `requestPresentationVerifierFromEnv()` (`request-verifier.ts`), 1:1
  port of the above (async, since `bootstrapSigningKey()`'s keystore lookup
  is async in Node).

## [0.1.7] — 2026-11-27

Issue #42: an individual agent had no equivalent of the Trust Anchor
Registry's key history — a DID Document carried exactly one
`verificationMethod`, so rotating an agent's own signing key made every
credential/presentation it had already signed (and anything it signed
with the old key afterward) unverifiable the moment the DID Document
published only the new key. `verify_presentation_proof()`'s holder
binding also had no historical-fallback path at all (it only checked
`trusted_issuer_keys`), unlike `verify_signature()`'s issuer-key
fallback via `TrustAnchorRegistryClient.resolve_historical()`.

### Added

- `VerificationMethod` (`stls_id_models.py`) gains `valid_from`/
  `valid_until`/`revoked_at`, all optional (`None` default, backward
  compatible with every DID Document published before this change) —
  same semantics as `TrustAnchorEntry`'s own fields.
- `stls_id_did.py`: `rotate_agent_signing_key()` (pure, in-memory:
  closes the current verification method, appends a new one, repoints
  `authentication`/`assertionMethod`), `rotate_signing_key()` (full
  orchestration: new private key via `IdentityKeystoreBase.rotate()` +
  persisted, updated DID Document), `current_verification_method()`
  (the rotation-safe replacement for `verification_method[0]`),
  `resolve_holder_key_at()` (resolves the key generation valid for a
  given signing timestamp), `agent_id_from_verification_method_id()`,
  and `make_did_document_holder_key_resolver()` (builds the resolver
  `Sentinel` now accepts, see below).
- `IdentityKeystoreBase.rotate(agent_id)` — unconditionally generates
  and persists a new signing key, unlike `get_or_create()`.
- `Sentinel.__init__` gains `holder_key_resolver`, an async callable
  checked as a fallback by `verify_presentation_proof()` when a holder
  key isn't in `trusted_issuer_keys` — the per-agent analogue of
  `trust_registry`, intentionally a separate parameter since an
  agent's key history lives in its own DID Document, not the shared
  Trust Anchor Registry.

### Changed

- `Sentinel.verify_presentation_proof()` is now `async def` (was
  sync) — required to await the new `holder_key_resolver` fallback,
  same reason `verify_signature()` is already async. Every caller in
  this package and its tests now awaits it.

### Fixed

- `load_identity_presenter()`, `load_delegation_presenter()`
  (`stls_id_presentation.py`) and `load_delegation_manager()`
  (`stls_id_delegation.py`) always hardcoded
  `verification_method_id={holder_did}#key-1` — correct before this
  release (there was only ever one key generation), but WRONG the
  moment an agent actually rotates: a `DelegationManager`/
  `IdentityPresenter` built with a stale id signs with the CURRENT
  private key while claiming a verification method a verifier finds
  CLOSED at the signature's own timestamp, failing verification
  outright. All three now accept an optional `verification_method_id`
  the caller can resolve itself (e.g. via `current_verification_method()`
  on the agent's own `DIDDocument`) and pass through; omitted, they
  keep the exact same `#key-1` default as before — fully backward
  compatible. Found while checking `samples/server/sofia-admin`'s
  Grantor agent for issue #42 fallout: its own `tools_delegation.py`
  docstring already flagged "no rotation yet, issue #42" as the reason
  it caches its `DelegationManager` for the life of the process.

## [0.1.6] — 2026-11-27

Issue #74: authorization scope was never propagated from identity
verification to the tool/action executor. `RequestPresentationVerifier.verify_request()`
unpacked and verified the presented credential(s) — including the
`OperationalCredential`'s `scope` — then discarded all of it the
moment `.ok` was True, leaving stls-a2a's and stls-mcp's
`identity_verifier` hooks with a bare boolean. This is the
stls-identity side of the fix; see `python/stls-a2a` 0.1.13 and
`python/stls-mcp` 0.1.10 for how the verified result now actually
reaches the A2A agent handler and the MCP tool call.

### Added

- `PresentationVerificationResult` (`stls_id_request_verifier.py`) now
  carries `requestor_did`, `grantor_did`, and `scope` alongside
  `ok`/`error`, populated on every successful `verify_request()` call.
  `scope` is `None` for a plain identity presentation (no delegation
  involved) and the `OperationalCredential`'s own scope dict
  (unchanged, still opaque to this layer) for a delegated one —
  `None` vs. an intentionally empty `{}` is a real distinction, not
  defaulted away.

## [0.1.5] — 2026-11-27

Issue #65 audit, extended here from `stls-mcp`/`stls-a2a`: checked
every `try/except ImportError` guard and every unconditional import
against what `pyproject.toml` actually declares as mandatory vs.
optional. `python/stls-core`, `node/stls-core`, and `node/stls-identity`
came back clean; this package had two real, distinct issues.

### Fixed

- `stls_id_keystore.py`, `stls_id_credential_cache.py` (both classes),
  `stls_id_postgres_store.py` (both stores), `stls_id_trust_registry_store.py`
  — six `try/except ImportError` guards around `redis`/`asyncpg`
  imports, as if either might be absent. Both are already MANDATORY
  dependencies here (`redis>=5.0`, `asyncpg>=0.29` in `dependencies`,
  no extras group) — dead code, same class of bug found in
  `stls-mcp`'s 0.1.9. Now plain, unconditional module-level imports;
  they fail loudly instead of silently degrading if `stls_core`'s own
  install is ever genuinely broken.
- `httpx` was declared only in the `[dev]` extra, while
  `stls_id_status.py` (`fetch_status_bit()`/
  `fetch_remote_credential_status()`) imports it unconditionally at
  module level, reachable from `__init__.py`. This worked today only
  because `stls_core`'s own mandatory dependencies happen to pull in
  `httpx` transitively (confirmed with a clean venv installing ONLY
  this package's own declared deps) — fragile, not something this
  package should rely on staying true. `httpx>=0.27` moved to the main
  `dependencies`.

`node/stls-identity` was audited too and found already clean (its own
`pg` dynamic import is correctly in `optionalDependencies`, everything
else is a genuinely-mandatory static import) — no change needed there,
version bumped anyway to stay numerically aligned with this release.

Also corrected `__version__` in `__init__.py` again — it had drifted
back to `"0.1.3"` despite 0.1.4's changelog recording the same fix;
this is the second time, so treat this constant as untrustworthy until
it's generated from `pyproject.toml` instead of hand-maintained.

## [0.1.4] — 2026-11-23

Issue #54 — a Requestor-side loader to present a received delegation
(Operational Credential), mirroring #45's `load_identity_presenter()`
and #51's `load_delegation_manager()`.

### Added

- `OperationalCredentialCacheBase`/`OperationalCredentialCacheFactory`
  (memory/redis backends) in `stls_id_credential_cache.py` — cache for
  Operational Credentials an agent has RECEIVED via delegation. A
  collection, not a single slot (an agent can hold several at once,
  from different Grantors), promoted from
  `samples/server/sofia-admin`'s own hand-rolled Redis calls
  (`cache_operational_credential`/`get_cached_operational_credential`/
  `list_cached_operational_credentials`), same promotion #45 already
  did for the Identity Credential cache.
- `load_delegation_presenter(agent_id, operational_credential_id,
  grantor_identity_credential, *, governing_authority_host)` in
  `stls_id_presentation.py` — resolves the Requestor's own key and a
  specific cached Operational Credential, returns a ready-to-use
  `IdentityPresenter` carrying both the Operational Credential and the
  Grantor's Identity Credential. Deliberately does NOT resolve
  `grantor_identity_credential` itself — the caller supplies it (e.g.
  via `get_cached_identity_credential(grantor_agent_id)`), mirroring
  `validate_external_operational_credential`'s own design (issue #48):
  the Grantor's identity is always separately-supplied data, not
  auto-resolved, since it isn't part of "the Requestor's own identity".

### Fixed

- `IDENTITY_CREDENTIAL_CACHE_BACKEND`/`_REDIS_URL`/`_REDIS_NAMESPACE`
  (issue #45) were never documented in this package's own
  `.env.example` — a real gap found while adding the equivalent section
  for the new Operational Credential cache. Both are now documented.
- Corrected `__version__` in `__init__.py`, which had drifted from
  `pyproject.toml`'s actual version since 0.1.1.

### Tests

- 109 tests (was 99) — 10 new covering the Operational Credential
  cache (roundtrip, expiry, multi-credential collection per agent,
  delete) and `load_delegation_presenter()` end to end, including a
  full real-crypto roundtrip verified via `Sentinel.unpack_presentation()`
  dispatching to `verify_delegation_chain()` — the exact server-side
  path a real `identity_verifier` would take.

## [0.1.3] — 2026-11-22

Issue #51 — a generalized loader for a real Grantor agent, mirroring
issue #45's `load_identity_presenter()`.

### Added

- `load_delegation_manager(agent_id, *, governing_authority_host,
  status_list_manager, status_list_publish_url, audit_hook=None)` in
  `stls_id_delegation.py` — loads an already-bootstrapped,
  already-issued-with-`roles=["grantor"]` agent's own identity and
  returns a ready-to-use `DelegationManager`. Returns `None` if the
  agent has no signing key yet, no cached Identity Credential yet, or
  its credential doesn't declare the `"grantor"` role — same
  off-by-default posture as every other loader in this package.
  Status-list wiring (which Redis/HTTP endpoint publishes revocations)
  stays the caller's responsibility, passed through unchanged, since
  it's shared platform infrastructure, not part of "my own identity".

### Tests

- 99 tests (was 95) — 4 new covering `load_delegation_manager()`: no
  key, no cached credential, credential without the grantor role, and
  a full roundtrip that actually issues a real Operational Credential
  with it.

## [0.1.2] — 2026-11-22

Issue #49 — encryption at rest for the Redis-backed signing-key
keystore.

### Security

- `RedisIdentityKeystore` now seals every private key with AES-256-GCM
  before `SET` and opens it after `GET`, when `STLS_CORE_ATREST_KEY`
  is set — reuses `stls_core.AtRestCipher` (issue #20) with its own
  domain-separation label (`b"stls-identity/keystore"`), so the same
  KEK can safely serve both stores without key reuse across them.
  Opt-in: unset, keys are stored in plaintext exactly as before this
  release, with a one-time warning logged at construction.
- Dropped the base64 encoding this module previously used for the
  plaintext case — raw bytes now, same wire shape `stls_core`'s own
  `RedisKeyStore` already uses. Not backward-compatible with
  previously-written plaintext entries from 0.1.1 or earlier; see
  `samples/server/sofia-admin/server/*/identity_manager/reset_identity_data.py`
  if migrating an existing deployment's keys.
- `get()` now fails closed (returns `None`, logs the error) on a
  decryption failure (e.g. a rotated/wrong KEK) instead of raising —
  same posture as `stls_core.providers.RedisKeyStore.get()`.

### Dependencies

- Raised the `stls_core` dependency floor to `>=0.1.11` (was `>=0.1.1`)
  — needed `AtRestCipher` exported from `stls_core`'s own `__init__.py`
  (it existed since issue #20 but wasn't importable by sibling
  packages until now).

### Tests

- 95 tests (was 91) — 4 new covering `RedisIdentityKeystore` end to
  end against a real Redis (previously untested: only
  `InMemoryIdentityKeystore` had any coverage at all): plaintext
  roundtrip, encrypted roundtrip, stored-bytes-differ-from-plaintext,
  and fail-closed behavior on a wrong KEK.

## [0.1.1] — 2026-11-20

Issue #15 gap #1 — connects this package's DID/VC/Verifiable-Presentation
engine to a real `stls-a2a` call for the first time, plus its
follow-up (issue #45): generalizes the sofia-admin coordinator's
hand-rolled identity-loading pattern into reusable package primitives.
See [`python/stls-a2a` 0.1.11](../stls-a2a/CHANGELOG.md) for the
transport side of the same change.

### Added

- `RequestPresentationVerifier` (`stls_id_request_verifier.py`) — the
  server-side bridge `stls-a2a`'s `identity_verifier` hook calls into,
  checking the `X-STLS-Identity-Presentation` header against a
  server-minted challenge.
- `IdentityPresenter`/`attach_identity_presentation_header` (client
  side) in `stls_id_presentation.py`.
- `IdentityCredentialCacheBase`/`IdentityCredentialCacheFactory`
  (memory/redis backends) — cache for an agent's own current Identity
  Credential, separate lifecycle from `IdentityKeystoreBase` (TTL =
  the credential's own `validUntil`, no manual cleanup), new module
  `stls_id_credential_cache.py`.
- `load_identity_presenter(agent_id, *, governing_authority_host)` and
  `identity_challenge_handler_from_env()` in `stls_id_presentation.py`
  — one call, driven entirely by `IDENTITY_AGENT_ID`/
  `GOVERNING_AUTHORITY_HOST`, builds a `stls-a2a`
  `identity_challenge_handler` from whatever's already bootstrapped in
  the keystore/credential cache. Unset env var means "present no
  identity", same off-by-default posture as every other piece of
  issue #15/#45.
- `decode_multibase_ed25519_public_key` and `fetch_status_bit`/
  `fetch_remote_credential_status` now exported from the package
  `__init__.py` — both already existed as internal logic but weren't
  importable, forcing callers (e.g. `samples/server/sofia-admin`) to
  duplicate them locally instead of depending on the package.

### Fixed

- **Security**: `PresentationProof.challenge` wasn't covered by the
  signature (signed before being set) — a captured Verifiable
  Presentation's challenge could be forged and replayed without the
  holder's private key. Now signs over proof-minus-`proofValue` on
  both sides, so the challenge is part of what's actually signed.

### Tests

- 91 tests (was 68 as of 0.1.0) — including 10 new covering the
  credential cache and the generalized loader end to end (real signing
  key + real cached credential + Sentinel verification).

## [0.1.0] — first version

### Added

**Phase 1 — Identity**
- DID Document (`did:web`), Ed25519 signing-key bootstrap, dedicated
  persistent no-TTL keystore (not `ArqitKeyStoreBase`, different
  semantics: that one is for ephemeral session keys)
- Identity Credential (`NetworkAuthorityCredential`), issued alongside
  the existing API key, never as a replacement
- Real RFC 8785 (JCS) canonicalization, not a `sort_keys`
  approximation — necessary to make independently implemented bridges
  converge on the same signed bytes

**Phase 2 — Delegation and federation**
- Operational Credential — Grantor → Requestor delegation, depth-limit
  1 enforced at runtime (an `isinstance` check, not just convention)
- Revocation via status list — bitstring on Redis, same atomic-Lua
  pattern as `stls:revoked`, 5-minute MRI, fail-closed verification
- HTTP Identity Bridge (DID Document + status list), backed by Postgres
- Verifiable Presentation — bundle of one or two credentials with
  holder binding and replay protection via challenge
- Trust Anchor Registry — recognized Authorities (Option A,
  centralized), with key history: a rotation doesn't invalidate
  credentials signed before the rotation
- Live hookup of the registry to the `Sentinel`: `verify_signature()`
  attempts historical resolution when a key isn't in the current
  cache, before rejecting

**W185 alignment** (response to colleagues' contribution)
- Fixed `verificationMethod.controller`: the agent itself, not the
  Governing Authority
- `proof.type` → `DataIntegrityProof` / `cryptosuite: eddsa-jcs-2022`
  (was `Ed25519Signature2020`, with the wrong implicit canonicalization)
- `schemaVersion`, `principalRef`, `keyStorageTier` as declarative
  metadata on the Identity Credential
- `roles` field + explicit check in `DelegationManager`: having a
  valid identity is no longer enough to act as a Grantor

### Release notes

- Requires `stls-core` as a local dependency (`[tool.uv.sources]`,
  relative path `../stls-core`) — **the exact project name must be
  confirmed** against the real `[project.name]` in `stls-core`'s
  `pyproject.toml` before publishing to a private index
- 68 tests, against real Postgres/Redis/crypto where relevant
- Not yet included: VP bundle wire format in `stls-a2a`, per-agent
  key rotation, hardware-backed keystore, Option B/C governance,
  hybrid PQC for signing, selective disclosure

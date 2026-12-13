# Changelog

All notable changes to **stls-identity (Node.js)** are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
Versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html),
and tracks the version of [`python/stls-identity`](../../python/stls-identity/CHANGELOG.md),
of which this package is the TypeScript port.

---

## [0.1.15] — 2026-12-13

1:1 port of `python/stls-identity` 0.1.15 (issue #84, performance):
caches `fetchRemoteCredentialStatus()`'s result instead of doing a
live HTTP fetch on every single call — a single delegation-pair
presentation already triggered 2 such fetches per incoming request
(`RequestPresentationVerifier.verifyRequest()`).

### Added

- **`CachedStatusResolver`** (`status-cache.ts`): wraps any
  `StatusResolver` with a TTL cache keyed by `(statusListUrl, index)`.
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
  (and `loadDelegationManager()`) accept an optional `statusCache` —
  `revoke()` evicts the matching entry right after flipping the
  status-list bit, so a verifier sharing that cache (same process with
  the memory backend, or a shared Redis) doesn't keep serving a
  pre-revocation cache hit for up to the full TTL. Optional and
  `undefined` by default — a deployment not using `CachedStatusResolver`
  has nothing to evict.
- **`requestPresentationVerifierFromEnv()`** now wraps its status
  resolver in `CachedStatusResolver` by default, closing the gap this
  issue was filed against.

### Fixed

- `STLS_IDENTITY_NODE_VERSION` (`index.ts`) had drifted from
  `package.json`'s actual version since 0.1.8 — corrected to track it.

## [0.1.14] — 2026-12-13

1:1 port of `python/stls-identity` 0.1.14 (issue #113, security):
closes the part deferred from #101/0.1.13 — authenticated status-list
freshness.

### Fixed

- **A published `StatusListCredential` was never signed, and
  "freshness" meant this process's own fetch-time clock, not anything
  the issuer attested to.** A compromised or spoofed status-list host
  could serve a stale or doctored bitstring and have it trusted at
  face value. `fetchStatusBit()` and `fetchRemoteCredentialStatus()`
  gain an opt-in `keyResolver` option
  (`StatusListKeyResolver = (verificationMethodId: string) => Promise<Uint8Array | null>`):
  when given, the status list is fetched AS a `StatusListCredential`,
  its signature verified (via the already-generic
  `verifyCredentialSignature()` from `signing.ts`) before any bit is
  trusted, and the returned freshness timestamp is the credential's
  own signed `validFrom` instead of `new Date()`. An unsigned,
  unknown-signer, wrong-key, or tampered-after-signing document throws
  instead of being trusted. Omitting `keyResolver` (the default) keeps
  the exact pre-#113 behavior.
- **`requestPresentationVerifierFromEnv()`** now passes a
  `keyResolver` wired to the same trusted Governing Authority key
  already used for `NetworkAuthorityCredential`/`OperationalCredential`
  verification — every caller of this convenience wrapper gets the
  authenticated status-list path by default.
- **`fetchStatusBit()`/`fetchRemoteCredentialStatus()`'s
  `keyResolver` left undefined was a silent fallback to the
  unauthenticated path** (found by external review, before this
  release ever went out). Reframed in both doc comments as the
  explicit LEGACY, UNAUTHENTICATED path, and every call on that path
  now logs a `console.warn` — no behavior change, just no longer
  silent.

## [0.1.13] — 2026-12-12

1:1 port of `python/stls-identity` 0.1.13 (issue #101, security, parts
1 and 2 — part 3, authenticated status-list freshness, is tracked as a
separate issue).

### Fixed

- **`RequestPresentationVerifier.verifyRequest()` fetched a
  credential's revocation status BEFORE verifying its issuer
  signature.** A forged (unsigned, or signed with the wrong key)
  credential would still trigger a real HTTP request to whatever URL
  it named in `credentialStatus.statusListCredential` — handing an
  attacker a signature-free way to make this service issue requests to
  a URL of their choosing. Split `Sentinel.verify()` into
  `verifySignatureAndWindow()` (no fetch) and the existing
  `verifyNotRevoked()` (the fetch-dependent part); `verifyRequest()`
  now calls the former on every credential BEFORE resolving its
  status, for both the plain-identity and delegation branches.
- **`fetchStatusBit()`'s status-list URL was fully attacker/issuer
  controlled with no validation (SSRF).** Hardened: only `https` is
  accepted; the host is resolved and every candidate address checked
  against a loopback/RFC1918/link-local/multicast/reserved/cloud-metadata
  blocklist up front, before any connection is attempted, via the new
  `isPublicAddress()`/`assertHostResolvesToPublicAddress()`; the real
  connection uses a custom `https.request()` `lookup` option
  (`safeLookup()`) that re-validates and is the ONLY DNS resolution the
  connection ever performs, so a second, independent resolution can
  never hand back a different, unvalidated address (DNS rebinding);
  redirects are rejected rather than followed; the response body is
  capped at 10 MiB, read via streaming rather than buffered whole.

## [0.1.12] — 2026-12-12

1:1 port of `python/stls-identity` 0.1.12 (issue #102, security).

### Fixed

- **A revoked Trust Anchor key can no longer be resurrected by lying
  about a credential's signing time.** `proof.created` is never covered
  by a credential's own signature (set only after signing), yet it was
  the sole input used to decide which historical key to check a
  signature against. An attacker holding an old, revoked key could
  therefore sign a credential today, claim `created` was from before
  the revocation, and have it verify — defeating key revocation for
  the historical-verification fallback path entirely.
  `TrustAnchorEntry` gains a `revocationReason` field
  (`"rotation" | "compromise"`), now required on every call to
  `revokeKey()`/`revokeAuthority()`. A `"compromise"` revocation makes
  `getKeyValidAt()`/`getKeyValidAtByVerificationMethod()` refuse the
  key for ANY claimed signing time, including one backdated to before
  the revocation — closing the bypass. `"rotation"` keeps the
  original, narrower behavior (reject only from the revocation instant
  onward), for a key generation retired with no suspicion of
  compromise, where genuinely older signatures should stay verifiable.
  Fail-closed by construction: the lenient, windowed exception is
  granted ONLY when `revocationReason` is explicitly `"rotation"` —
  any other value, including a legacy `undefined`/`null` left by a row
  revoked by an earlier version of this code (before this field
  existed), is an absolute bar, same as an explicit `"compromise"`.
  `getDdl()` now also emits `ALTER TABLE ... ADD COLUMN IF NOT EXISTS
  revocation_reason`, so a table created by an earlier version picks
  up the new column on next startup.

## [0.1.11] — 2026-12-11

1:1 port of `python/stls-identity` 0.1.11 (issue #98, security).

### Fixed

- **`Sentinel.verifyPresentationProof()` now binds `holder` to both the
  signer and the presented credential's subject.** Previously it only
  proved that SOME trusted/resolvable key signed the presentation — it
  never checked that key belonged to `holder`, nor that `holder`
  matched the credential actually being presented. Since credentials
  are signed public attestations, not secrets, any registered agent
  could attach another agent's validly-issued credential to a
  presentation signed with its own key and be treated as that other
  agent. Two checks were added: `holder` must equal the DID derived
  from `proof.verificationMethod` (the signer's own DID), and `holder`
  must equal the correct credential's subject — the single identity
  credential's subject for a plain presentation, or the
  `OperationalCredential`'s subject specifically for a delegation
  presentation (the Grantor's own `NetworkAuthorityCredential`,
  bundled alongside it, legitimately has a different subject and must
  not be checked against `holder`).

## [0.1.10] — 2026-12-07

1:1 port of `python/stls-identity` 0.1.10 (issue #42 follow-up — closes
the "still-open limitation" noted at the end of 0.1.9's own Fixed
section below).

### Added

- **Key ROTATION (issue #42) now resolved automatically, with ZERO
  caller-side wiring** — 1:1 port of the Python mechanism below.
  `identityChallengeHandlerFromEnv()` and every caller of
  `loadIdentityPresenter()`/`loadDelegationPresenter()` stay exactly
  as simple as before this fix; no lifespan hook, no sample-code
  changes. `IdentityPresenter` gained an optional
  `verificationMethodIdResolver` — an async, zero-arg callable
  resolved LAZILY, exactly once, the first time `onChallenge()`
  actually runs, then cached for the presenter's whole lifetime.
  `loadIdentityPresenter()`/`loadDelegationPresenter()` wire it
  automatically whenever the caller omits `verificationMethodId` (the
  common case) — an explicit value still bypasses it entirely.
- **Same mechanism extended to `DelegationManager`/
  `loadDelegationManager()`** (`delegation.ts`) — a Grantor agent
  signs Operational Credentials, not VerifiablePresentations, but was
  exposed to the identical staleness. `DelegationManager` gained the
  same optional `verificationMethodIdResolver` constructor option,
  resolved lazily exactly once on the first real
  `issueOperationalCredential()` call; `loadDelegationManager()` wires
  it automatically whenever `verificationMethodId` is omitted, same as
  the presenter side. This closes the gap that previously meant
  `samples/server/sofia-admin/server/grantor_agent/tools_delegation.py`'s
  `_get_delegation_manager()` had to resolve
  `resolveCurrentVerificationMethodId()` eagerly, by hand, before the
  loader call — that file no longer calls it directly at all; the
  loader call alone is now sufficient.
- New `resolveCurrentVerificationMethodId()` (`presentation.ts`): the
  actual DID-Document lookup (`PostgresDIDDocumentStore` +
  `currentVerificationMethod()`) both mechanisms above call
  internally. Returns `undefined` — logging a warning — if
  `IDENTITY_PG_DSN` is unset or the agent has no DID Document on
  record, so the caller falls back to the `${holderDid}#key-1` default
  rather than failing outright. No real caller needs to invoke it
  directly anymore.
- Signing-KEY rotation itself still requires a process restart, by
  design — see the design-decision comment on issue #42.

## [0.1.9] — 2026-12-05

1:1 port of `python/stls-identity` 0.1.9 (issue #90 — stale identity
credential presentation).

### Fixed

- `IdentityPresenter` (`presentation.ts`): new optional
  `credentialRefresh` constructor parameter (sync or async), re-invoked
  on **every** `onChallenge()` call to re-resolve the credential(s) to
  present, instead of signing over a snapshot frozen at construction
  time. `onChallenge()` is now `async` (returns
  `Promise<Record<string, string>>`) — not a breaking change for any
  real caller: stls-mcp's `identityChallengeHandler` hook already
  declared and awaited `Record<string, string> | Promise<Record<string, string>>`.
  Throws if the refresh finds nothing (revoked with nothing reissued
  yet) rather than silently presenting an empty or stale VP.
  `credentials` is now optional — at least one of
  `credentials`/`credentialRefresh` is required.
- `loadIdentityPresenter()`/`loadDelegationPresenter()` now build their
  returned presenter with `credentialRefresh` wired to re-read,
  respectively, `IdentityCredentialCacheFactory`/
  `OperationalCredentialCacheFactory` on every challenge.
  `grantorIdentityCredential` is deliberately NOT refreshed in
  `loadDelegationPresenter()` (unchanged, caller-supplied, by design).
- **`IdentityCredentialCacheFactory`/`OperationalCredentialCacheFactory`
  memory backend is now a process-wide singleton**: previously,
  `build()` for `backend=="memory"` returned a brand-new, empty store
  on every call, which would have silently defeated the live-refresh
  fix above. New `resetMemorySingleton()` static method on each
  factory, test-only.
- Key ROTATION (not reissue) remains a separate, still-open limitation
  (issue #42).

## [0.1.8] — 2026-11-28

1:1 port of `python/stls-identity` 0.1.8 (issue #80 follow-up).

### Added

- `requestPresentationVerifierFromEnv()` (`request-verifier.ts`):
  environment-driven wiring for stls-mcp's `identityVerifier` option — the
  verifier-side counterpart of `identityChallengeHandlerFromEnv()`. Async
  (unlike the Python version's sync `request_presentation_verifier_from_env()`),
  since `bootstrapSigningKey()`'s keystore lookup is async in Node. Off by
  default; throws if enabled without `GOVERNING_AUTHORITY_HOST`/
  `IDENTITY_PG_DSN`.

## [0.1.7] — 2026-11-27

1:1 port of `python/stls-identity` 0.1.7 (issue #42): an individual
agent had no equivalent of the Trust Anchor Registry's key history — a
DID Document carried exactly one `verificationMethod`, so rotating an
agent's own signing key made every credential/presentation it had
already signed unverifiable the moment the DID Document published
only the new key. `verifyPresentationProof()`'s holder binding also
had no historical-fallback path at all, unlike `verifySignature()`'s
issuer-key fallback via `TrustAnchorRegistryClient.resolveHistorical()`.

### Added

- `VerificationMethod` (`models.ts`) gains `validFrom`/`validUntil`/
  `revokedAt`, all optional (backward compatible with every DID
  Document published before this change) — same semantics as
  `TrustAnchorEntry`'s own fields.
- `did.ts`: `rotateAgentSigningKey()`, `rotateSigningKey()`,
  `currentVerificationMethod()` (the rotation-safe replacement for
  `verificationMethod[0]`), `resolveHolderKeyAt()`,
  `agentIdFromVerificationMethodId()`, and
  `makeDidDocumentHolderKeyResolver()`.
- `IdentityKeystoreBase.rotate(agentId)` — unconditionally generates
  and persists a new signing key, unlike `getOrCreate()`.
- `Sentinel`'s `SentinelOptions` gains `holderKeyResolver`, checked as
  a fallback by `verifyPresentationProof()` when a holder key isn't in
  `trustedIssuerKeys` — a separate option from `trustRegistry`, since
  an agent's key history lives in its own DID Document, not the shared
  Trust Anchor Registry.

### Changed

- `Sentinel.verifyPresentationProof()` is now `async` (was sync) —
  required to await the new `holderKeyResolver` fallback. Every caller
  in this package and its tests now awaits it.

### Fixed

- `loadIdentityPresenter()`, `loadDelegationPresenter()`
  (`presentation.ts`) and `loadDelegationManager()` (`delegation.ts`)
  always hardcoded `` `${holderDid}#key-1` `` — correct before this
  release, WRONG the moment an agent actually rotates (same issue as
  the Python port's own 0.1.7 fix — see that CHANGELOG entry for the
  full reasoning). All three now accept an optional
  `verificationMethodId` option the caller can resolve itself (e.g.
  via `currentVerificationMethod()`); omitted, they keep the same
  `#key-1` default — fully backward compatible.

## [0.1.6] — 2026-11-27

1:1 port of `python/stls-identity` 0.1.6 (issue #74): authorization
scope was never propagated from identity verification to the
tool/action executor. `RequestPresentationVerifier.verifyRequest()`
unpacked and verified the presented credential(s) — including the
`OperationalCredential`'s `scope` — then discarded all of it once
`ok` was true.

### Added

- `PresentationVerificationResult` now carries `requestorDid`,
  `grantorDid`, and `scope` alongside `ok`/`error`, populated on every
  successful `verifyRequest()` call. `scope` stays `undefined` for a
  plain identity presentation (no delegation involved) and is the
  `OperationalCredential`'s own scope object (unchanged, still opaque
  to this layer) for a delegated one.

## [0.1.5] — 2026-11-27

No `.ts` source changes. Version bump only, to stay numerically aligned
with `python/stls-identity` 0.1.5 (issue #65's dependency-guard audit,
extended to `stls-identity` after the `stls-mcp`/`stls-a2a` passes).
That fix was Python-only: six dead `try/except ImportError` guards
around already-mandatory `redis`/`asyncpg` imports, plus `httpx`
having been under-declared (only in `[dev]`, despite being used
unconditionally). `node/stls-identity` was audited for the same class
of issue and confirmed already clean — its own `pg` dynamic import is
correctly in `optionalDependencies`, every other import is a
genuinely-mandatory static one. Nothing to fix here.

## [0.1.4] — 2026-11-26

First release — TypeScript port of `python/stls-identity`'s DID/VC
identity layer (issue #47), Phases 1-5: `did.ts`, `models.ts`,
`presentation.ts`, `signing.ts`, `verifier.ts` (`Sentinel`),
`request-verifier.ts`, `keystore.ts`, `credential-cache.ts`,
`status.ts`, `postgres-store.ts`, `trust-registry-store.ts`,
`trust-registry-client.ts`, `issuer.ts` (`IdentityManager`),
`delegation.ts` (`DelegationManager`). Cross-language wire
compatibility verified with a frozen golden-vector fixture shared with
`python/stls-identity`'s own test suite, plus live Node-issue/
Python-verify and Python-issue/Node-verify checks — which caught a
real bug: Python's `Sentinel` re-validates an incoming credential/
presentation into a Pydantic model before canonicalizing it for
signature verification, and Pydantic's own datetime round-trip format
differs from plain `Date.toISOString()` (a zero-millisecond fraction
is dropped entirely; a non-zero one is expanded to 6-digit
microseconds) — fixed with `toPydanticIsoString()` in `models.ts`.
Phase 6 (`bridge.ts`'s FastAPI route wiring, and actually wiring this
package into `node/stls-a2a`/`node/stls-mcp`) stays out of scope, per
the issue.

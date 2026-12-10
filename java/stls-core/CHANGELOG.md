# Changelog

All notable changes to **stls-core (Java/JVM)** are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
Versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html),
and tracks the version of [`python/stls-core`](../../python/stls-core/CHANGELOG.md)
and [`node/stls-core`](../../node/stls-core/CHANGELOG.md), of which this
package is the Java/JVM port.

---

## [Unreleased]

Continues the scaffold started for issue #94. Still version 0.1.12 —
no new release cut, same package, more of it ported.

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

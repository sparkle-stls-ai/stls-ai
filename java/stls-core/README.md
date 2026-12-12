# stls-core (Java / JVM)

Java/JVM port of [`python/stls-core`](../../python/stls-core/README.md) —
the same encrypted envelope, the same handshake, a bit-compatible wire
format. It is the foundation for issue
[#94](https://github.com/sparkle-stls-ai/stls-ai/issues/94) (bringing
STLS's encrypted-channel transport to Spring Boot services), but this
module itself is framework-agnostic — no Spring/servlet dependency —
exactly like `python/stls-core` has no FastAPI dependency and
`node/stls-core` has no Express dependency.

**Status: scaffold, growing.** The crypto core (`ai.stls.core.crypto`),
both the `base` and `pqc` key providers, the in-memory session cache,
both handshake flows (standard and PQC), the HTTP retry helper, and the
client-side HTTP handshake driver, the provider factories
(`KeyProviderFactory`/`KeySessionProviderFactory`, dispatching `base`/
`pqc`/`arqit` by name), encryption-at-rest (`AtRestCipher`), the
Redis-backed session cache, API-key auth (`ai.stls.core.auth`, incl.
the Postgres/Redis loaders, revocation, and the background refresher),
and the whole Arqit provider — the key-store layer
(`ArqitKeyStore`/`InMemoryArqitKeyStore`/`RedisArqitKeyStore`/
`KeySessionProviderArqit`, fully self-contained) and the SDK-calling
provider (`KeyProviderClientArqit`/`KeyProviderServerArqit`/
`KeyProviderArqit`, native — talks to the real Arqit Java SDK
in-process, no sidecar) — are ported and verified with a JUnit mirror
of the Python/Node test suite — enough for a full, real
client-to-server handshake + encrypted round trip against `base`/`pqc`
over real HTTP, no mocking, with sessions surviving a process restart
via a real Redis. The SDK-calling Arqit provider has since been
verified against the real Arqit cloud too, including the P2P
session-key agreement step (`ArqitRealCloudEndToEndTest`, committed
but skipped by default — only runs when `ARQIT_CLIENT_CONFIG`/
`ARQIT_SERVER_CONFIG` point at real, already-provisioned devices):
client and server independently resolve the identical session key.
Getting there surfaced and fixed a real bug shared identically with
python/stls-core's `arqit_py` (`ArqitKeyNotifier` was silently
dropping P2P-type keys before reaching the SDK's own receiver-side
`IKeyManager`) — see CHANGELOG.md for the full story. Device
registration stays out of scope for this package itself (same as
`arqit_py`); MQTT transport and SSL client certs are also still not
wired — see its package's `package-info.java` for the full scoping
note. The protocol-hardening trio — long-term handshake identity
(#99), version negotiation (#106), and the post-handshake anti-replay
window (#100) — has also now landed, with full cross-language
signature interop and two real end-to-end handshakes against Python
and Node clients confirmed; issue #105 (the Redis-backed
`PendingChallengeCache` / identity-challenge cache) has **not** been
ported here yet — deliberately deferred, not forgotten: it exists in
`python`/`node` `stls-core` purely as infrastructure for
`stls-mcp`/`stls-a2a`'s identity-presentation challenge flow, and
neither of those has a Java port yet either, so there's no consumer
here to port it for. Revisit once `java/stls-mcp` or `java/stls-a2a`
exists. See [Porting status](#porting-status).

Issue #94's actual motivating use case — this package used from a real
Spring Boot webservice — now has a working sample pair:
[`samples/server/20_server_springboot`](../../samples/server/20_server_springboot/README.md)
/ [`samples/client/20_client_springboot`](../../samples/client/20_client_springboot/README.md),
a real `@RestController`/`@SpringBootApplication` (embedded Tomcat, no
sidecar) using `Handshake`/`HandshakePqc`/`ClientHandshake`/
`StlsTransport.encryptJson`/`decryptJson` directly. Verified PASS end
to end against all three providers, `arqit` against the real cloud —
see that sample's own README for the full matrix, including two
further classpath conflicts the real Arqit SDK jars only surface
inside an actual Spring Boot process (not this package's own bare
JUnit classpath), fixed entirely in the sample without touching this
package.

## Porting status

| Python module | Node | Java | Status | Notes |
|---|---|---|---|---|
| `stls_core_constants.py` | `constants.ts` | `StlsCoreConstants.java` | ✅ | `ENV_ARQIT_PY_*` deliberately omitted — Node-sidecar-only, not applicable (see below) |
| `stls_core_crypto.py` | `crypto.ts` | `crypto/` (`Hkdf`, `StlsEnvelope`, `StlsTransport`, `HandshakeProof`, `StlsDirection`, `DerivedKeys`) | ✅ | unit-verified against the same T01-T23 cases as `crypto.smoke.ts` (T19/T23 don't apply — `StlsDirection` is a type-safe enum); no real cross-language fixture exchange yet (unlike Node vs. Python) |
| `providers/..._base.py` | `providers/base.ts` | `providers/base/` | ✅ | — |
| `providers/..._pqc.py` | `providers/pqc.ts` | `providers/pqc/` (`PqcCrypto`, `PqcKeyStore`, `KeySessionProviderPqc`, `KeyProviderClientPqc`, `KeyProviderServerPqc`, `KeyProviderPqc`) | ✅ | BouncyCastle (`org.bouncycastle.crypto.params.MLKEM*`) for ML-KEM-768 (FIPS 203 final — pinned to BC 1.87, since 1.78.1 only has the pre-final draft "Kyber"), BC's X25519 for the other half; own JUnit round-trip coverage (no liboqs-python/@noble vectors exercised — not cross-language verified, unlike `base`); ML-KEM private key kept as a live BC object, not raw bytes, see `PqcCrypto`'s Javadoc |
| `stls_core_providers_keystore.py` | — (python-only; Node has no equivalent, sidecar carries its own state) | `providers/arqit/` (`ArqitKeyStore`, `InMemoryArqitKeyStore`, `RedisArqitKeyStore`, `ArqitKeyStoreFactory`) | ✅ | fully self-contained — no real Arqit cloud or SDK dependency; same `stls:ks:{ns}:...` Redis wire layout as Python, optional `STLS_CORE_ATREST_KEY` sealing, and the device-level owner lock from python/stls-core issue #38; verified against a real disposable `redis-server` process the test spawns itself |
| `stls_core_providers_arqit_py.py` (`KeySessionProviderArqitPy`) | `providers/arqit-sidecar.ts` (partial) | `providers/arqit/` (`KeySessionProviderArqit`) | ✅ | the FIFO/hint-kid key-delivery protocol against concurrent handshakes on one long-running server instance; blocking by construction, bridged to `CompletableFuture` via a dedicated daemon executor (mirrors Python's `loop.run_in_executor()`); unit-verified with `InMemoryArqitKeyStore`, no real cloud needed |
| `stls_core_providers_arqit_py.py` (`KeyProviderClientArqitPy`/`KeyProviderServerArqitPy`/`KeyProviderArqitPy`) | `providers/arqit-sidecar.ts` (partial) | `providers/arqit/` (`ArqitDeviceConfig`, `ArqitKeyNotifier`, `KeyProviderClientArqit`, `KeyProviderServerArqit`, `KeyProviderArqit`) | ✅ | **native**, not a sidecar — talks to the real Arqit Java SDK (`uk.arqit.device.*`) in-process; see [Arqit SDK setup](#arqit-sdk-setup); device registration is out of scope (assumed already done out-of-band, exactly matching the Python originals' own scope); only the "socket" transport is wired (MQTT, SSL client certs deliberately not — see the package's `package-info.java`); the process-wide `start()` serialization python/stls-core's provider needed after a confirmed real-cloud deadlock is carried forward by analogy (`ArqitProviderSupport.START_LOCK`) but **not independently confirmed for the real Java SDK**; **verified against the real Arqit cloud**, including P2P session-key agreement, via `ArqitRealCloudEndToEndTest` (committed, skipped unless real device configs are supplied via env vars — see CHANGELOG.md); found and fixed a real bug shared identically with `arqit_py` along the way (P2P keys were silently dropped before reaching the SDK's own receiver-side `IKeyManager`) |
| `providers/..._factory.py` | `providers/factory.ts` | `providers/` (`KeyProviderFactory`, `KeySessionProviderFactory`) | ✅ | simpler than Node's: no sidecar/socket-role resolution to carry (`arqit` here is native, not a sidecar); `arqit` is dispatched **reflectively** against `ai.stls.core.providers.arqit.KeyProviderArqit` (never a direct compile-time reference), so `java/stls-core` keeps building for anyone without the proprietary SDK jars — see `KeyProviderFactory`'s own Javadoc; since issue #110, that reflective lookup runs against an `ArqitIsolatedClassLoader` (built lazily from `ARQIT_SDK_JARS_DIR`, see "Arqit SDK setup" below) instead of the caller's own classloader — the whole `ai.stls.core.providers.arqit` package, plus `org.bouncycastle.*`, gets a classloader-isolated copy, so the Arqit SDK + its FIPS BouncyCastle jars never touch the app's own shared runtime classpath at all; `GetSessionProviderOptions` (immutable record, `with*` copies) stands in for Python's kwargs / the TS options object |
| `stls_core_session.py` (memory) | `session.ts` (memory) | `session/` (`SessionCache`, `InMemorySessionCache`, `SessionCacheFactory`) | ✅ | unit-verified against the M13-M16 max-age cases in `session.smoke.ts` (issue #6); `synchronized` throughout — unlike Python/Node, a Spring deployment is genuinely multi-threaded |
| `stls_core_session.py` (redis) | `session-redis.ts` | `session/` (`RedisSessionCache`) | ✅ | built on [Lettuce](https://lettuce.io/) (async, `CompletableFuture`-friendly — same role as Node's `redis` npm package, a hard dependency there too, unlike Python's optional `[redis]` extra); same Redis wire layout as Python/Node (interoperable on a shared instance), same env vars; `StlsDirection` stays Jackson-agnostic — the `"c2s"`/`"s2c"` wire strings are converted locally in this class; verified against a real disposable `redis-server` process the test spawns itself (self-contained, no external Redis needed to run `./gradlew test`), mirroring node's R15-R18 max-age cases plus direction round-tripping; the `STLS_CORE_ATREST_KEY` integration itself isn't exercised there (no env-var mutation in this test suite — see `AtRestCipher`'s own direct coverage) |
| `stls_core_handshake.py` | `handshake.ts` | `handshake/` (`Handshake.performHandshake`, `Handshake.verifyHandshakeProof`) | ✅ | unit-verified against the H01-H18 cases in `handshake.smoke.ts`, incl. all six proof-tampering checks (issue #36); async via `CompletableFuture` — see the class Javadoc for how failures surface (`CompletionException`-wrapped) |
| `stls_core_handshake_pqc.py` | `handshake-pqc.ts` | `handshake/` (`HandshakePqc`) | ✅ | unit-verified against the P01-P04 proof-tampering cases in `handshake.smoke.ts`, plus two full local round trips (provider-based and free-function client paths) that neither Python nor Node has as a same-process unit test; now also carries #99/#106 — long-term identity signing (`HandshakeIdentitySigner`) and protocol version negotiation (`SUPPORTED_PROTOCOL_VERSIONS`) — see `HandshakeIdentity` row below and CHANGELOG `[0.1.16]` |
| `stls_core_client_handshake.py` | `client-handshake.ts` | `handshake/` (`ClientHandshake.performClientHandshake`, `ClientHandshake.performPqcClientHandshake`) | ✅ | built on `java.net.http.HttpClient` (JDK 11+, no extra dependency) — no new library needed, unlike Python (httpx) or Node (global `fetch`); verified end-to-end against a real local `com.sun.net.httpserver.HttpServer` (JDK built-in), not mocked — exercises the full client/server round trip over real HTTP for both flows; `options` are small immutable records (`PerformClientHandshakeOptions`, `PerformPqcClientHandshakeOptions`) with `with*` copy methods, Java's idiom for the optional-kwargs pattern Python/Node get for free; now also verifies the server's #99 identity signature (`HandshakeIdentityVerifier`, explicit or `StaticPinnedKeyVerifier.fromEnv()`), rejecting the handshake on a missing/invalid signature or an unmet `STLS_HANDSHAKE_IDENTITY_REQUIRED` |
| `stls_core_handshake_identity.py` | `handshake-identity.ts` | `handshake/` (`HandshakeIdentity`, `HandshakeIdentitySigner`, `HandshakeIdentityVerifier`, `StaticPinnedKeySigner`, `StaticPinnedKeyVerifier`) | ✅ | hybrid Ed25519 + ML-DSA-65 long-term handshake identity (issue #99), via BouncyCastle's lightweight crypto API (`MLDSAParameters`/`Ed25519*Parameters`), not JCE `Signature`; `StaticPinnedKeyVerifier` requires **both** signatures valid when both trusted keys are configured; cross-language signature interop confirmed in all 6 directions (Java↔Python, Java↔Node, Python↔Node) plus two full real end-to-end handshakes (real Python client and real Node client, each against a real Java `HttpServer`-based PQC handshake server) — see CHANGELOG `[0.1.16]` |
| `stls_core_anti_replay.py` | `anti-replay.ts` + `anti-replay-redis.ts` | `antireplay/` (`AntiReplayWindow`, `InMemoryAntiReplayWindow`, `RedisAntiReplayWindow`, `RedisAntiReplayWindowOptions`, `AntiReplayWindowFactory`) | ✅ | post-handshake message replay detection (issue #100), keyed on the message's IV rather than a sequence number (no wire-format change, no cross-replica counter coordination needed); in-memory is `synchronized` LRU+TTL, Redis uses a single atomic `SET NX EX` round trip; verified against a real disposable `redis-server` process the test spawns itself, including a two-independent-instances-same-Redis case proving the cross-replica race is actually closed; the in-memory backend's LRU cap (`STLS_ANTI_REPLAY_CACHE_MAX`) can evict an entry before its TTL expires under load — shrinking the effective replay-protection window below `STLS_ANTI_REPLAY_WINDOW_SECONDS` — so a throttled warning is logged when that happens, same as Python/Node |
| `stls_core_http_retry.py` | `http-retry.ts` | `httpretry/` (`HttpRetry.sendWithRetry`) | ✅ | same env vars (`STLS_HTTP_RETRY_ATTEMPTS`, `STLS_HTTP_RETRY_BACKOFF_SECONDS`), same transient-failure definition (thrown connection error or 502/503/504, never a 4xx or other 5xx); linear backoff via `CompletableFuture.delayedExecutor`, no blocking `Thread.sleep` |
| `stls_core_atrest.py` | `atrest.ts` | `atrest/` (`AtRestCipher`) | ✅ | AES-256-GCM under a key derived (via `Hkdf.expand`) from a locally-held KEK + domain-separation label; opt-in via `STLS_CORE_ATREST_KEY`, issue #20; JDK-native (`javax.crypto`), no extra dependency |
| `auth/*.py` | `auth/*.ts` | `auth/` (`KeyRecord`, `ApiKeyCrypto`, `AuthConfig`, `ApiKeyLoader`/`StaticLoader`/`FileLoader`/`PostgresLoader`, `RedisKeyCache`, `BackgroundRefresher`, `ApiKeyManager`/`ApiKeyManagerGroup`) | ✅ | API-key auth with revocation, scope/endpoint checks, structured audit, and a `BackgroundRefresher` keeping a Redis cache in sync with the loader; `RedisKeyCache` issues its Redis commands sequentially rather than inside Lettuce's MULTI/EXEC (connection-scoped there, unlike node-redis's client-side-batched `multi()` — every write here was already "best-effort" on the Python/Node side too, so true atomicity was never required except for the lock release, which uses a single atomic Lua `EVAL`); `FileLoader` is **JSON only** (Python/Node's YAML support is itself only an optional dependency that falls back to JSON when absent — same fallback here, always); `PostgresLoader` is an **eager** dependency (`org.postgresql:postgresql`), unlike Python's lazy `asyncpg` import / Node's dynamic `pg` import (no reflection-free equivalent in Java) — ported faithfully from the TS/Python source, and since verified against a real PostgreSQL instance (`PostgresLoaderRealDbTest`, skipped unless `AUTH_PG_DSN` is set, same gating pattern as `ArqitRealCloudEndToEndTest`): confirmed the JDBC SQL, `TEXT[]` array columns, `JSONB` metadata, `TIMESTAMPTZ` expiry and the `revoked` filter all round-trip correctly, not just compile — a gap neither Python's nor Node's own `PostgresLoader`/`loaders-postgres.ts` has closed yet either; verified end-to-end (incl. `ApiKeyManager.fromStatic`/`fromLoader`, revoke, expiry, scope-denial, health) against a real disposable `redis-server` process the test spawns itself, same self-contained pattern as `RedisSessionCacheTest` |

Legend: ✅ ported and verified · ⬜ not ported (package exists with a `package-info.java` TODO).

## Why the Arqit provider will be native here

`node/stls-core` has no native Node SDK for Arqit's SKA-Platform™, so it
bridges to Python's `arqit_py` provider through a sidecar process (see
`python/stls-core/sidecar/`). Java is different: Arqit ships a real
Java/Kotlin SDK (`uk.arqit.device.*` — registration, provisioning,
peering, monitoring, common), so `ai.stls.core.providers.arqit` talks
to Arqit directly, in-process — the first `stls-core` port able to do
that without a sidecar.

## Arqit SDK setup

The Arqit SKA-Platform™ Java/Kotlin SDK is **proprietary and is never
committed to this repository** — same rule as the Python wheels in
`python/stls-core/arqit_wheels/` (gitignored) and
`python/stls-core/arqit_utility/` (gitignored entirely). `java/stls-core/arqit_sdk/`
is gitignored for the same reason (see root `.gitignore`).

To build the full `providers.arqit` module (the SDK-calling provider,
not just the key-store layer) locally:

1. Obtain the SDK from Arqit (currently v26.06) — not from this
   repository. As of v26.06, Arqit no longer ships one shaded
   (`-all.jar`) jar per module; resolve the full dependency tree
   (e.g. via the SDK's own Maven coordinates against Arqit's private
   repository) into a flat jar folder instead.
2. Lay the resolved jars out under `java/stls-core/arqit_sdk/` as
   three groups:
   ```
   java/stls-core/arqit_sdk/
     arqit-quantumcloud-common/arqit-device-common-sdk-*.jar
     arqit-quantumcloud-registration/arqit-device-registration-sdk-*.jar
     arqit-quantumcloud-provisioning/arqit-device-provisioning-sdk-*.jar
     arqit-quantumcloud-peering/arqit-device-peering-sdk-*.jar
     arqit-quantumcloud-mqtt-common/arqit-device-mqtt-common-sdk-*.jar
     arqit-quantumcloud-monitoring/arqit-device-monitoring-sdk-*.jar
     arqit-quantumcloud-policy/arqit-device-policy-sdk-*.jar
     _shared-deps/               # everything else resolved (grpc, kotlin,
                                  # kotlinx, ktor, jackson, micronaut, netty,
                                  # log4j, okhttp, liboqs-java, the SDK's own
                                  # split contract/crypto/domain jars, ...)
     _fips-deps/                 # bc-fips, bcpqc-fips, bctls-fips, bcutil-fips
                                  # — see the runtime gotcha below; kept apart
                                  # from _shared-deps on purpose
   ```
   The one-jar-per-module layout above is only the SDK's own 7
   modules; everything the SDK's `pom`/Gradle metadata pulls in
   transitively goes in `_shared-deps/`, and the 4 FIPS BouncyCastle
   jars go in their own `_fips-deps/` — never mixed into
   `_shared-deps/` (see below for why). Keeping a previous SDK
   version's jars around under e.g. `arqit_sdk/26.01/` for rollback is
   fine; `build.gradle.kts` excludes any `26.*/` subfolder from its
   file trees.
3. `build.gradle.kts` already wires `arqit_sdk/**/*.jar` (minus
   `_fips-deps/` and any `26.*/` archive folder) in as a
   `compileOnly`/`testCompileOnly` file tree, excluding the
   registration module's jar (see below) — an empty/missing directory
   does not break the build, `providers.arqit`'s SDK-calling files
   (everything except `ArqitDeviceConfig`) are simply excluded from
   compilation in that case, and `KeyProviderFactory` falls back to a
   clear runtime error for `KEY_PROVIDER_NAME=arqit` instead of failing
   to compile.

Gotchas discovered while wiring this up, all already handled in
`build.gradle.kts`, worth knowing if you touch this file:

- (SDK ≤ 26.01 only, kept for history) every module used to ship as a
  fat (`-all.jar`) jar bundling its own full copy of BouncyCastle — an
  **older** one than the `bcprov-jdk18on:1.87` this project pins for
  its PQC provider (final FIPS 203 ML-KEM). Putting those jars on the
  **test runtime** classpath let that bundled copy shadow the real
  one, silently breaking every PQC/handshake test with
  `NoSuchMethodError`/`SecurityException` — not just this package's
  own tests. As of v26.06's thin jars this specific shadowing risk is
  gone, but the underlying rule stays: nothing in this port's own test
  suite constructs real `uk.arqit.device.*` objects at runtime (no
  live device to test against), so the SDK is only ever added to
  `testRuntimeOnly` for the one real-cloud test below, never for the
  rest of the suite.
- The registration module's jar bundles its own (older)
  `org.junit.jupiter.api.Assertions`, missing `assertInstanceOf`
  (added in JUnit 5.8) — shadowing the real one breaks `compileTestJava`
  module-wide. Fixed by excluding that one jar from the file tree
  entirely: registration is out of scope for this port anyway (see the
  package's `package-info.java`), so nothing here references it.
- **(New in v26.06)** the SDK's internal HTTPS client
  (`BCSSLContextProvider`, used by every real device-auth/
  provisioning/policy call) now requires FIPS BouncyCastle
  (`org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider`) to be
  present **at runtime** — a `NoClassDefFoundError` otherwise, only
  surfacing when a real device call is actually made (invisible at
  compile time, invisible in the default `./gradlew test` run). The 4
  FIPS jars (`bc-fips`/`bcpqc-fips`/`bctls-fips`/`bcutil-fips`) go in
  their own `arqit_sdk/_fips-deps/`, wired into `testRuntimeOnly`
  **only** under the same env-var gate that already isolates
  `ArqitRealCloudEndToEndTest` to run alone — FIPS and non-FIPS
  BouncyCastle share the same `org.bouncycastle.jcajce.provider.*`
  package namespace as this project's own pinned `bcprov-jdk18on:1.87`
  and are not meant to coexist on one classpath, which is exactly why
  that test already had to run in isolation for the earlier shadowing
  reason above.

Requires Java 17 (the SDK's own stated minimum).

### Using `arqit` at runtime in a consuming app (issue #110)

Everything above is about *building* `java/stls-core` itself (the
`compileOnly`/`testCompileOnly`/gated-`testRuntimeOnly` wiring in its
own `build.gradle.kts`). A separate concern is what a consuming app —
a Spring Boot service, say — needs to do to actually run
`KEY_PROVIDER_NAME=arqit` against the real cloud: **nothing on its own
build script.** `KeyProviderFactory.getProvider("arqit")` builds an
`ArqitIsolatedClassLoader` itself, lazily, scanning the directory named
by the `ARQIT_SDK_JARS_DIR` environment variable (same layout as
`arqit_sdk/` above — SDK module jars, `_shared-deps/`, `_fips-deps/`,
raw and unmodified, no stripping) the first time "arqit" is actually
requested. A consuming app:

- for `base`/`pqc` only: adds nothing beyond
  `implementation("ai.stls:stls-core")` — never sets
  `ARQIT_SDK_JARS_DIR`, and nothing in this package ever looks at the
  Arqit SDK at all.
- for `arqit`: sets `ARQIT_SDK_JARS_DIR` (and whatever device config
  env vars `KeyProviderArqit` otherwise needs) when it runs, same as
  any other runtime configuration — no Gradle changes.

See `samples/server/20_server_springboot/README.md`'s "Why there's no
jar stripping here" for the three classpath conflicts this design
avoids (signer mismatch, SLF4J provider ambiguity, BouncyCastle version
shadowing) by simply never putting the Arqit SDK jars on the app's own
shared runtime classpath, and `ArqitIsolatedClassLoader`'s own Javadoc
for exactly which two package prefixes it overrides and why everything
else needs no override at all.

## Building

```bash
cd java/stls-core
./gradlew build
```

The Gradle toolchain is pinned to Java 17 and auto-downloads one via
the Foojay resolver if your machine doesn't have it locally (see
`settings.gradle.kts`).

## Distributing a build (issue #95)

This package is **not published to Maven Central or GitHub Packages**
(see issue #95: verifying the `ai.stls` namespace there needs a DNS
TXT record on `stls.ai`, and nobody on this project currently has DNS
access to that domain — not a technical blocker, a decided scope cut).
`group = "ai.stls"` above stays as-is regardless; it's only Maven
Central/npm/PyPI-style *publishing* that's out of scope, not the
coordinates themselves — the composite-build wiring every sample here
already uses (`includeBuild("../../../java/stls-core")`) doesn't need
either.

Two ways to get a usable jar out of this package for somewhere that
composite-build wiring doesn't reach:

- **Plain jar files**, for manually copying wherever they're needed:
  ```bash
  cd java/stls-core
  ./gradlew build
  ```
  Produces `build/libs/stls-core-<version>.jar` (plus
  `-sources.jar`/`-javadoc.jar`, from `withSourcesJar()`/
  `withJavadocJar()` above) — ordinary build outputs, nothing
  publish-specific about them.
- **A local Maven repository**, for another Gradle/Maven project on
  the same machine to depend on as `ai.stls:stls-core:<version>`
  without any `includeBuild`/`file:` path wiring of its own:
  ```bash
  cd java/stls-core
  ./gradlew publishToMavenLocal
  ```
  Installs the same three jars plus the generated POM into
  `~/.m2/repository/ai/stls/stls-core/<version>/` — the
  `publishing { ... from(components["java"]) }` block below already
  supports this target; it's the exact same wiring a real Maven
  Central publish would reuse, just pointed at the local repository
  instead.

## Versioning

This package's version tracks
[`python/stls-core`](../../python/stls-core/CHANGELOG.md) and
[`node/stls-core`](../../node/stls-core/CHANGELOG.md) — all three stay
on the same version number.

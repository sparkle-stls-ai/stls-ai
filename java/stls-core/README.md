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
`pqc` by name), encryption-at-rest (`AtRestCipher`), the Redis-backed
session cache, API-key auth (`ai.stls.core.auth`, incl. the
Postgres/Redis loaders, revocation, and the background refresher), and
the Arqit key-store layer (`ai.stls.core.providers.arqit`'s
`ArqitKeyStore`/`InMemoryArqitKeyStore`/`RedisArqitKeyStore`/
`KeySessionProviderArqit` — fully self-contained, no real Arqit cloud
needed) are ported and verified with a JUnit mirror of the Python/Node
test suite — enough for a full, real client-to-server handshake +
encrypted round trip against either provider over real HTTP, no
mocking, with sessions surviving a process restart via a real Redis.
What's left — the actual SDK-calling Arqit provider
(`KeyProviderClientArqit`/`KeyProviderServerArqit`/`KeyProviderArqit`)
— needs the real Arqit Java SDK jars, a real device identity, and a
live cloud session to negotiate keys against; it's laid out with a
detailed scoping note in the package's own `package-info.java` but not
implemented yet. See [Porting status](#porting-status).

## Porting status

| Python module | Node | Java | Status | Notes |
|---|---|---|---|---|
| `stls_core_constants.py` | `constants.ts` | `StlsCoreConstants.java` | ✅ | `ENV_ARQIT_PY_*` deliberately omitted — Node-sidecar-only, not applicable (see below) |
| `stls_core_crypto.py` | `crypto.ts` | `crypto/` (`Hkdf`, `StlsEnvelope`, `StlsTransport`, `HandshakeProof`, `StlsDirection`, `DerivedKeys`) | ✅ | unit-verified against the same T01-T23 cases as `crypto.smoke.ts` (T19/T23 don't apply — `StlsDirection` is a type-safe enum); no real cross-language fixture exchange yet (unlike Node vs. Python) |
| `providers/..._base.py` | `providers/base.ts` | `providers/base/` | ✅ | — |
| `providers/..._pqc.py` | `providers/pqc.ts` | `providers/pqc/` (`PqcCrypto`, `PqcKeyStore`, `KeySessionProviderPqc`, `KeyProviderClientPqc`, `KeyProviderServerPqc`, `KeyProviderPqc`) | ✅ | BouncyCastle (`org.bouncycastle.crypto.params.MLKEM*`) for ML-KEM-768 (FIPS 203 final — pinned to BC 1.87, since 1.78.1 only has the pre-final draft "Kyber"), BC's X25519 for the other half; own JUnit round-trip coverage (no liboqs-python/@noble vectors exercised — not cross-language verified, unlike `base`); ML-KEM private key kept as a live BC object, not raw bytes, see `PqcCrypto`'s Javadoc |
| `stls_core_providers_keystore.py` | — (python-only; Node has no equivalent, sidecar carries its own state) | `providers/arqit/` (`ArqitKeyStore`, `InMemoryArqitKeyStore`, `RedisArqitKeyStore`, `ArqitKeyStoreFactory`) | ✅ | fully self-contained — no real Arqit cloud or SDK dependency; same `stls:ks:{ns}:...` Redis wire layout as Python, optional `STLS_CORE_ATREST_KEY` sealing, and the device-level owner lock from python/stls-core issue #38; verified against a real disposable `redis-server` process the test spawns itself |
| `stls_core_providers_arqit_py.py` (`KeySessionProviderArqitPy`) | `providers/arqit-sidecar.ts` (partial) | `providers/arqit/` (`KeySessionProviderArqit`) | ✅ | the FIFO/hint-kid key-delivery protocol against concurrent handshakes on one long-running server instance; blocking by construction, bridged to `CompletableFuture` via a dedicated daemon executor (mirrors Python's `loop.run_in_executor()`); unit-verified with `InMemoryArqitKeyStore`, no real cloud needed |
| `stls_core_providers_arqit_py.py` (`KeyProviderClientArqitPy`/`KeyProviderServerArqitPy`/`KeyProviderArqitPy`) | `providers/arqit-sidecar.ts` (partial) | `providers/arqit/` | ⬜ | will be **native**, not a sidecar — a Java/Kotlin Arqit SDK exists (`uk.arqit.device.*`), see [Arqit SDK setup](#arqit-sdk-setup); the genuinely big, risky remainder — needs the real SDK jars, a real device identity config, and a live Arqit cloud session, none of which a disposable local JUnit test can exercise; see the package's own `package-info.java` for the full scoping note (process-wide `DeviceMetadata` singleton deadlock, FIFO ordering race, device owner-lock — all root-caused against the real cloud on the Python side, expect the same here) |
| `providers/..._factory.py` | `providers/factory.ts` | `providers/` (`KeyProviderFactory`, `KeySessionProviderFactory`) | ✅ | simpler than Node's: no sidecar/socket-role resolution to carry (`arqit` here is native, not a sidecar), so it just dispatches `base`/`pqc` by name and gives a clear "recognized but not implemented yet" error for `arqit`; `GetSessionProviderOptions` (immutable record, `with*` copies) stands in for Python's kwargs / the TS options object |
| `stls_core_session.py` (memory) | `session.ts` (memory) | `session/` (`SessionCache`, `InMemorySessionCache`, `SessionCacheFactory`) | ✅ | unit-verified against the M13-M16 max-age cases in `session.smoke.ts` (issue #6); `synchronized` throughout — unlike Python/Node, a Spring deployment is genuinely multi-threaded |
| `stls_core_session.py` (redis) | `session-redis.ts` | `session/` (`RedisSessionCache`) | ✅ | built on [Lettuce](https://lettuce.io/) (async, `CompletableFuture`-friendly — same role as Node's `redis` npm package, a hard dependency there too, unlike Python's optional `[redis]` extra); same Redis wire layout as Python/Node (interoperable on a shared instance), same env vars; `StlsDirection` stays Jackson-agnostic — the `"c2s"`/`"s2c"` wire strings are converted locally in this class; verified against a real disposable `redis-server` process the test spawns itself (self-contained, no external Redis needed to run `./gradlew test`), mirroring node's R15-R18 max-age cases plus direction round-tripping; the `STLS_CORE_ATREST_KEY` integration itself isn't exercised there (no env-var mutation in this test suite — see `AtRestCipher`'s own direct coverage) |
| `stls_core_handshake.py` | `handshake.ts` | `handshake/` (`Handshake.performHandshake`, `Handshake.verifyHandshakeProof`) | ✅ | unit-verified against the H01-H18 cases in `handshake.smoke.ts`, incl. all six proof-tampering checks (issue #36); async via `CompletableFuture` — see the class Javadoc for how failures surface (`CompletionException`-wrapped) |
| `stls_core_handshake_pqc.py` | `handshake-pqc.ts` | `handshake/` (`HandshakePqc`) | ✅ | unit-verified against the P01-P04 proof-tampering cases in `handshake.smoke.ts`, plus two full local round trips (provider-based and free-function client paths) that neither Python nor Node has as a same-process unit test |
| `stls_core_client_handshake.py` | `client-handshake.ts` | `handshake/` (`ClientHandshake.performClientHandshake`, `ClientHandshake.performPqcClientHandshake`) | ✅ | built on `java.net.http.HttpClient` (JDK 11+, no extra dependency) — no new library needed, unlike Python (httpx) or Node (global `fetch`); verified end-to-end against a real local `com.sun.net.httpserver.HttpServer` (JDK built-in), not mocked — exercises the full client/server round trip over real HTTP for both flows; `options` are small immutable records (`PerformClientHandshakeOptions`, `PerformPqcClientHandshakeOptions`) with `with*` copy methods, Java's idiom for the optional-kwargs pattern Python/Node get for free |
| `stls_core_http_retry.py` | `http-retry.ts` | `httpretry/` (`HttpRetry.sendWithRetry`) | ✅ | same env vars (`STLS_HTTP_RETRY_ATTEMPTS`, `STLS_HTTP_RETRY_BACKOFF_SECONDS`), same transient-failure definition (thrown connection error or 502/503/504, never a 4xx or other 5xx); linear backoff via `CompletableFuture.delayedExecutor`, no blocking `Thread.sleep` |
| `stls_core_atrest.py` | `atrest.ts` | `atrest/` (`AtRestCipher`) | ✅ | AES-256-GCM under a key derived (via `Hkdf.expand`) from a locally-held KEK + domain-separation label; opt-in via `STLS_CORE_ATREST_KEY`, issue #20; JDK-native (`javax.crypto`), no extra dependency |
| `auth/*.py` | `auth/*.ts` | `auth/` (`KeyRecord`, `ApiKeyCrypto`, `AuthConfig`, `ApiKeyLoader`/`StaticLoader`/`FileLoader`/`PostgresLoader`, `RedisKeyCache`, `BackgroundRefresher`, `ApiKeyManager`/`ApiKeyManagerGroup`) | ✅ | API-key auth with revocation, scope/endpoint checks, structured audit, and a `BackgroundRefresher` keeping a Redis cache in sync with the loader; `RedisKeyCache` issues its Redis commands sequentially rather than inside Lettuce's MULTI/EXEC (connection-scoped there, unlike node-redis's client-side-batched `multi()` — every write here was already "best-effort" on the Python/Node side too, so true atomicity was never required except for the lock release, which uses a single atomic Lua `EVAL`); `FileLoader` is **JSON only** (Python/Node's YAML support is itself only an optional dependency that falls back to JSON when absent — same fallback here, always); `PostgresLoader` is an **eager** dependency (`org.postgresql:postgresql`), unlike Python's lazy `asyncpg` import / Node's dynamic `pg` import (no reflection-free equivalent in Java) — ported faithfully from the TS/Python source but **not verified against a real PostgreSQL instance** (none available in this sandbox); verified end-to-end (incl. `ApiKeyManager.fromStatic`/`fromLoader`, revoke, expiry, scope-denial, health) against a real disposable `redis-server` process the test spawns itself, same self-contained pattern as `RedisSessionCacheTest` |

Legend: ✅ ported and verified · ⬜ not ported (package exists with a `package-info.java` TODO).

## Why the Arqit provider will be native here

`node/stls-core` has no native Node SDK for Arqit's SKA-Platform™, so it
bridges to Python's `arqit_py` provider through a sidecar process (see
`python/stls-core/sidecar/`). Java is different: Arqit ships a real
Java/Kotlin SDK (`uk.arqit.device.*` — registration, provisioning,
peering, monitoring, common), so `ai.stls.core.providers.arqit` is
planned to talk to Arqit directly, in-process — the first `stls-core`
port able to do that without a sidecar.

## Arqit SDK setup

The Arqit SKA-Platform™ Java/Kotlin SDK is **proprietary and is never
committed to this repository** — same rule as the Python wheels in
`python/stls-core/arqit_wheels/` (gitignored) and
`python/stls-core/arqit_utility/` (gitignored entirely). `java/stls-core/arqit_sdk/`
is gitignored for the same reason (see root `.gitignore`).

To build the (not-yet-written) `providers.arqit` module locally:

1. Obtain the SDK from Arqit (`QuantumCloud-SDK-Java_Kotlin-*.zip` or
   equivalent) — not from this repository.
2. Place its module jars under `java/stls-core/arqit_sdk/`, e.g.:
   ```
   java/stls-core/arqit_sdk/
     arqit-quantumcloud-common/arqit-device-common-sdk-*.jar
     arqit-quantumcloud-registration/arqit-device-registration-sdk-*.jar
     arqit-quantumcloud-provisioning/arqit-device-provisioning-sdk-*.jar
     arqit-quantumcloud-peering/arqit-device-peering-sdk-*.jar
     arqit-quantumcloud-mqtt-common/arqit-device-mqtt-common-sdk-*.jar
     arqit-quantumcloud-monitoring/arqit-device-monitoring-sdk-*.jar
     arqit-quantumcloud-policy/arqit-device-policy-sdk-*.jar
   ```
3. `build.gradle.kts` already wires `arqit_sdk/**/*.jar` in as a
   `compileOnly`/`testCompileOnly`/`testRuntimeOnly` file tree — an
   empty/missing directory does not break the build, so nothing above
   is required until `providers.arqit` has code that needs it.

Requires Java 17 (the SDK's own stated minimum).

## Building

```bash
cd java/stls-core
./gradlew build
```

The Gradle toolchain is pinned to Java 17 and auto-downloads one via
the Foojay resolver if your machine doesn't have it locally (see
`settings.gradle.kts`).

## Versioning

This package's version tracks
[`python/stls-core`](../../python/stls-core/CHANGELOG.md) and
[`node/stls-core`](../../node/stls-core/CHANGELOG.md) — all three stay
on the same version number.

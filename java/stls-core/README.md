# stls-core (Java / JVM)

Java/JVM port of [`python/stls-core`](../../python/stls-core/README.md) —
the same encrypted envelope, the same handshake, a bit-compatible wire
format. It is the foundation for issue
[#94](https://github.com/sparkle-stls-ai/stls-ai/issues/94) (bringing
STLS's encrypted-channel transport to Spring Boot services), but this
module itself is framework-agnostic — no Spring/servlet dependency —
exactly like `python/stls-core` has no FastAPI dependency and
`node/stls-core` has no Express dependency.

**Status: scaffold.** The crypto core (`ai.stls.core.crypto`) and the
`base` key provider are ported and verified with a JUnit mirror of the
Python/Node test suite. Everything else — session cache, handshake,
auth, at-rest encryption, the PQC and Arqit key providers — is laid out
as packages with a `package-info.java` pointing at the exact
Python/Node source to port from, but not implemented yet. See
[Porting status](#porting-status).

## Porting status

| Python module | Node | Java | Status | Notes |
|---|---|---|---|---|
| `stls_core_constants.py` | `constants.ts` | `StlsCoreConstants.java` | ✅ | `ENV_ARQIT_PY_*` deliberately omitted — Node-sidecar-only, not applicable (see below) |
| `stls_core_crypto.py` | `crypto.ts` | `crypto/` (`Hkdf`, `StlsEnvelope`, `StlsTransport`, `HandshakeProof`, `StlsDirection`, `DerivedKeys`) | ✅ | unit-verified against the same T01-T23 cases as `crypto.smoke.ts`; no real cross-language fixture exchange yet (unlike Node vs. Python) |
| `providers/..._base.py` | `providers/base.ts` | `providers/base/` | ✅ | — |
| `providers/..._pqc.py` | `providers/pqc.ts` | `providers/pqc/` | ⬜ | planned: BouncyCastle (already in `build.gradle.kts`) for X25519 + ML-KEM-768, no native library to build unlike `liboqs-python` |
| `providers/..._arqit_py.py` | `providers/arqit-sidecar.ts` | `providers/arqit/` | ⬜ | will be **native**, not a sidecar — a Java/Kotlin Arqit SDK exists (`uk.arqit.device.*`), see [Arqit SDK setup](#arqit-sdk-setup) |
| `providers/..._factory.py` | `providers/factory.ts` | — | ⬜ | pointless before `pqc`/`arqit` exist — nothing to dispatch to yet |
| `stls_core_handshake.py` / `..._handshake_pqc.py` | `handshake.ts` / `handshake-pqc.ts` | `handshake/` | ⬜ | server-side `/stls/handshake`, `/stls/pqc/handshake`; the Spring `@RestController`/filter wiring for #94 belongs in a separate Spring-specific module, not here |
| `stls_core_client_handshake.py` | `client-handshake.ts` | `handshake/` | ⬜ | client-side driver, incl. session-expiry retry |
| `stls_core_session.py` | `session.ts` / `session-redis.ts` | `session/` | ⬜ | memory + Redis-backed |
| `stls_core_http_retry.py` | `http-retry.ts` | `httpretry/` | ⬜ | — |
| `stls_core_atrest.py` | `atrest.ts` | `atrest/` | ⬜ | opt-in encryption at rest, issue #20 |
| `auth/*.py` | `auth/*.ts` | `auth/` | ⬜ | API-key auth, incl. Postgres/Redis loaders |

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

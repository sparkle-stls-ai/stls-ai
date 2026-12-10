# Changelog

All notable changes to **stls-core (Java/JVM)** are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
Versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html),
and tracks the version of [`python/stls-core`](../../python/stls-core/CHANGELOG.md)
and [`node/stls-core`](../../node/stls-core/CHANGELOG.md), of which this
package is the Java/JVM port.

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

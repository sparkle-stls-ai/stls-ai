# 20_server_springboot — real Spring Boot webservice using java/stls-core

Server half of a 2-peer-node sample, same shape as
[`samples/server/13_server_core`](../13_server_core/README.md) (core-only,
direction-labeled, DIDComm-shaped messages, no `stls-a2a`/`stls-mcp`) —
but a **real Spring Boot webservice** (`@RestController`/`@SpringBootApplication`,
embedded Tomcat) instead of hand-rolled `node:http`, using
[`java/stls-core`](../../../java/stls-core) directly to encrypt/decrypt the
payload. This is the thing the Java port (issue #94) exists to make possible:
drop STLS session handshaking + payload encryption into an ordinary Spring
Boot service with a handful of lines, no sidecar process for `arqit`
(native in-process SDK call, unlike Node's Python-sidecar `arqit_py`).

## What this demonstrates

- `KeySessionProviderFactory.getSessionProvider(...)` resolved **once**
  at application startup (`StlsServerState`, a `@Component` with a
  `@PostConstruct` that blocks on the provider's own `start()` future) —
  same one-time-await pattern as the Node sample's `server.ts`.
- `Handshake.performHandshake()` / `HandshakePqc.performPqcHandshake()`
  wired straight into two `@PostMapping` methods (`StlsController`) — the
  library's `CompletableFuture`-returning API needs no adaptation for
  Spring MVC; `.join()` on a request thread is fine here (not a reactive
  / WebFlux app).
- `StlsTransport.encryptJson(Object)` / `decryptJson(Map<String,String>)`
  for the actual `/ping` round trip — Spring's own Jackson `ObjectMapper`
  binds `HandshakeRequest`/`PqcHandshakeRequest` (both already
  `@JsonProperty`-annotated records in `java/stls-core`) with zero extra
  configuration.
- Direction labeling: this node always hands `StlsDirection.S2C` to both
  handshake calls, so it encrypts outgoing traffic with its own `s2c`
  key and decrypts incoming traffic with the `c2s` key — the client
  (`StlsDirection.C2S`) does the opposite. See `StlsTransport`'s own
  Javadoc.

## Routes

| Route | Used by | Handler |
|---|---|---|
| `POST /stls/handshake` | `base`, `arqit` | `Handshake.performHandshake()` |
| `POST /stls/pqc/handshake` | `pqc` | `HandshakePqc.performPqcHandshake()` |
| `POST /ping` | all | decrypts the client's `c2s` envelope, logs it, replies with an `s2c`-encrypted "pong" (the original text uppercased + a marker) |

## Build

This is a Gradle **composite build**: `settings.gradle.kts` declares
`includeBuild("../../../java/stls-core")`, so `implementation("ai.stls:stls-core")`
below builds directly from that project's source — no `publishToMavenLocal`
step, the same spirit as the Node samples' `"stls-core": "file:../../../node/stls-core"`.

```bash
cd samples/server/20_server_springboot
./gradlew build -x test
```

(A Gradle wrapper is committed here — no system-wide Gradle install
needed, it downloads its own. A plain `gradle` works too if you have
Gradle 8.x already.)

## Running

```bash
cd samples/server/20_server_springboot
KEY_PROVIDER_NAME=base PORT=8301 ./gradlew bootRun
```

`KEY_PROVIDER_NAME=base|pqc|arqit` — same switch as every other sample
(note: Java's native Arqit provider is named `arqit`, not `arqit_py` —
there is no Python sidecar in this port, see `java/stls-core`'s own
README "Arqit SDK setup").

For `KEY_PROVIDER_NAME=arqit`, point at a provisioned device config:
```bash
cd samples/server/20_server_springboot
KEY_PROVIDER_NAME=arqit PORT=8301 \
ARQIT_SERVER_CONFIG=/path/to/java/stls-core/arqit_sdk/test-devices/server_config.json \
./gradlew bootRun
```
See `java/stls-core/arqit_sdk/notes.txt` (gitignored, local-only) for how
to provision a device pair — never committed, same as the proprietary
SDK jars themselves.

### Why the Arqit jars are re-zipped, not added raw

`build.gradle.kts` has a `stripArqitSdkJars` task that copies every jar
under `java/stls-core/arqit_sdk/*.jar` into this project's own `build/`
directory with (a) their code-signing signature files removed and
(b) their bundled `org/slf4j/**` and `org/apache/logging/**` classes
removed (confirmed via `unzip -l`: each `-all.jar` bundles the **full**
slf4j-api and log4j-core/api libraries, ~1500 entries, not just a
binder) and (c) their bundled `org/bouncycastle/**` classes removed
(the same jars also bundle a full, older copy of BouncyCastle) — those
stripped runtime jars, not the raw originals, go on `runtimeOnly`.
Three real, confirmed-the-hard-way conflicts without this:

1. **Signer mismatch.** The raw jars are code-signed; mixed with Spring
   Boot's own (unsigned) Logback classes under the same `org.slf4j`/
   `org.apache.logging.slf4j` packages, the JVM throws
   `SecurityException: signer information does not match`.
2. **Ambiguous SLF4J provider.** Even past that, SLF4J 2.x's
   `ServiceLoader`-based provider discovery picks up the Arqit jars'
   own bundled (and, separately, incompatible) logging runtime instead
   of Spring Boot's Logback, and Spring's own startup check
   (`LogbackLoggingSystem`) refuses to proceed.
3. **BouncyCastle version shadowing.** The jars are added to
   `runtimeOnly` unconditionally, for every `KEY_PROVIDER_NAME` (see
   the build script's own comment on why this isn't gated on it) — so
   even a `pqc`-only run has them on its classpath. Their bundled,
   older `org/bouncycastle/**` shadowed the pinned
   `bcprov-jdk18on:1.87` (`java/stls-core`'s own dependency):
   `PqcCrypto`'s X25519 keypair generation threw
   `java.lang.NoSuchMethodError` on
   `org.bouncycastle.math.ec.rfc7748.X25519.generatePublicKey`, a
   method only present in the newer, pinned version. Stripped the same
   way as slf4j/log4j; re-verified `arqit` has no regression against
   the real cloud afterwards — none of the real SDK's own code needs a
   BouncyCastle API the pinned 1.87 doesn't already have.

None of this ever surfaced in `java/stls-core`'s own
`ArqitRealCloudEndToEndTest`: that JUnit run has no competing logging
framework on its classpath (conflicts 1–2), and never exercises
`PqcCrypto` in the same JVM run as the Arqit jars (conflict 3) — a
Spring Boot app actually running both is what exposes all three. None
of Arqit's actual SDK code lives under `org.slf4j`/`org.apache.logging`/
`org.bouncycastle` (those are purely vendored dependencies), so
stripping those packages leaves the real SDK classes untouched.

A **separate**, unrelated classpath conflict — also real, also only
visible in a Spring context — needed a second, narrower fix: the Arqit
jars also bundle an older `kotlinx-serialization` runtime (the SDK is
Kotlin-based), which Spring MVC auto-detects and tries to use as a
response-writing candidate, failing with `NoSuchMethodError` on a
newer API Spring 6.2 expects. Since that one's plausibly load-bearing
for Arqit's *own* internal (Kotlin) code, it's **not** stripped from
the jars — instead `WebConfig` (a `WebMvcConfigurer`) removes just the
one conflicting `HttpMessageConverter` from Spring's list, leaving
Jackson (the only converter this sample actually uses) untouched.

**Possible future improvement:** an isolated classloader scoped to the
Arqit provider (parent-last/child-first, loading `org.slf4j`/
`org.apache.logging`/`org.bouncycastle`/`kotlinx.serialization` from
the Arqit jars inside that boundary instead of the app's own) would avoid touching
jar bytes at all and sidestep both conflicts at the source, rather
than stripping one and patching around the other. Not done here: it
needs careful handling of the thread-context classloader across
Spring's/Tomcat's own thread pools (the SDK's `CompletableFuture`s
cross threads) and a clean interface across the classloader boundary
— more complexity than this sample, whose only job is to demonstrate
all three providers working, warrants. Worth revisiting if
`java/stls-core` itself needs to run the Arqit provider inside a real
Spring Boot deployment, where the stripping approach would need to be
re-verified against whatever the actual app's own classpath looks
like, not re-done from scratch.

## Validated

Real round trips end to end for all three providers, run against this
exact Spring Boot server and the matching
[`20_client_springboot`](../../client/20_client_springboot/README.md).

| Provider | Handshake | Result | Last verified |
|---|---|---|---|
| `base` | `/stls/handshake`, fixed dev key | PASS | 2026-12-12 |
| `pqc` | `/stls/pqc/handshake`, real X25519+ML-KEM-768 KEM exchange | PASS | 2026-12-12 |
| `arqit` | no HTTP handshake payload travels the key — resolved via the real Arqit device in-process; still a real HTTP `/stls/handshake` proof exchange and `/ping` round trip | **currently broken** — see below | passed 2026-12-10, regressed by the v26.06 sync |

Example (`provider=arqit`, real cloud, **2026-12-10, before the v26.06
sync** — kept for reference, not representative of the current state):
```
=== 20_springboot core-only bidirectional ping/pong (Java/Spring Boot) — provider=arqit ===
  session established: session_id=a1f47575-48e3-440f-b7a0-682d678787fa
  sending (c2s): {text=hello from client-springboot (provider=arqit)}
  received (s2c): {text=HELLO FROM CLIENT-SPRINGBOOT (PROVIDER=ARQIT) — ACK FROM SERVER-SPRINGBOOT}
RESULT: PASS
```

Same shape (session established, c2s sent, s2c received, PASS)
re-confirmed for `base` and `pqc` on 2026-12-11.

### `arqit` is currently broken against the real cloud (issue #110)

As of the Arqit SDK v26.06 sync, `KEY_PROVIDER_NAME=arqit` fails at
startup with a `NoClassDefFoundError` coming from the SDK's own
`BCSSLContextProvider`. Two distinct bugs were stacked here:

1. **Fixed 2026-12-12.** `stripArqitSdkJars`'s logging-binder strip
   used to sweep the whole `org/apache/logging/**` subtree, which also
   removed `arqit_sdk/_shared-deps/log4j-api-kotlin-*.jar`'s own
   `org/apache/logging/log4j/kotlin/**` API classes —
   `BCSSLContextProvider` calls `LoggingFactoryKt` directly for its own
   logging, so this threw `NoClassDefFoundError` before the FIPS check
   below was ever reached. Narrowed the strip to the actual SLF4J
   binder/bridge (`org/apache/logging/slf4j/**`, `org/slf4j/impl/**`)
   and the log4j-core engine (`org/apache/logging/log4j/core/**`) —
   log4j-api and log4j-api-kotlin now survive intact; re-verified
   `base`/`pqc` have no regression from keeping more of the tree.
2. **Still open.** Past that, the SDK's internal HTTPS client needs a
   live `org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider` at
   runtime, and the FIPS jars (`arqit_sdk/_fips-deps/`) are deliberately
   excluded from this sample's shared runtime classpath to avoid a
   791-class collision with the pinned `bcprov-jdk18on:1.87` `pqc`
   needs (see the build script's own comment). `base`/`pqc` are
   unaffected either way (confirmed: neither touches the Arqit SDK's
   own HTTP client at all). See issue #110 for the full diagnosis and
   the planned fix (an isolated classloader scoped to the Arqit
   provider, already anticipated below under "Possible future
   improvement" before this regression existed).

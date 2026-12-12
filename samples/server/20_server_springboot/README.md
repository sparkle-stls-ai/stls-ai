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

For `KEY_PROVIDER_NAME=arqit`, point at a provisioned device config
**and** at the directory holding the proprietary SDK jars:
```bash
cd samples/server/20_server_springboot
KEY_PROVIDER_NAME=arqit PORT=8301 \
ARQIT_SDK_JARS_DIR=/path/to/java/stls-core/arqit_sdk \
ARQIT_SERVER_CONFIG=/path/to/java/stls-core/arqit_sdk/test-devices/server_config.json \
./gradlew bootRun
```
See `java/stls-core/arqit_sdk/notes.txt` (gitignored, local-only) for how
to provision a device pair — never committed, same as the proprietary
SDK jars themselves.

A `base`/`pqc`-only deployment (the common case this sample is meant
to model — a pre-existing Spring Boot service adding stls-ai) never
sets `ARQIT_SDK_JARS_DIR` and never touches anything Arqit-related:
`build.gradle.kts` has nothing Arqit-specific in it at all, and nothing
in `java/stls-core` even tries to look at that directory unless
`KEY_PROVIDER_NAME=arqit` is actually requested.

### Why there's no jar stripping here (issue #110)

Earlier versions of this sample put the Arqit SDK jars (re-zipped with
some packages stripped out) directly on this app's own shared runtime
classpath, unconditionally, for every `KEY_PROVIDER_NAME`. That caused
three real, confirmed conflicts — signer mismatch between the
code-signed Arqit jars and Spring's own unsigned Logback classes,
ambiguous SLF4J provider discovery, and `bcprov-jdk18on` version
shadowing (`PqcCrypto`'s X25519 breaking even on `pqc`-only runs) — plus
a separate Spring MVC auto-detection issue where the Arqit jars'
bundled `kotlinx-serialization` runtime got picked up as a response
converter candidate and failed with `NoSuchMethodError`. The jar
stripping and the `WebConfig` `HttpMessageConverter` workaround both
existed to paper over these.

`java/stls-core`'s `KeyProviderFactory` now loads the Arqit SDK jars
itself, raw and unmodified, through `ArqitIsolatedClassLoader` — a
`URLClassLoader` built fresh from `ARQIT_SDK_JARS_DIR` only when
`getProvider("arqit")` is actually called, scoped so that `uk.arqit.device.*`
and the FIPS BouncyCastle classes never touch this app's own shared
classpath at all. This removes all four problems at the root instead
of working around each one:

- The isolated classloader never shares a classpath with Spring Boot's
  own Logback/slf4j-api at all, so there's no signer mismatch and no
  SLF4J provider ambiguity to begin with — both were purely a
  same-classpath problem.
- `org.bouncycastle.` is resolved child-first inside the isolated
  loader, so the FIPS jars' copy of (e.g.) `X25519` never shadows the
  pinned `bcprov-jdk18on:1.87` `pqc` needs on the app's own classpath —
  they're simply never on the same classpath together.
- `kotlinx.serialization` is never visible to Spring's own
  `ClassUtils.isPresent` check either (same reasoning), so Spring never
  auto-detects a Kotlin-serialization converter in the first place —
  no `WebConfig` workaround needed any more (removed).

See `ArqitIsolatedClassLoader`'s own Javadoc in `java/stls-core` for
the two package prefixes it actually overrides (`org.bouncycastle.`
and `ai.stls.core.providers.arqit.` itself) and why everything else
needs no override at all once the SDK jars are off the app's main
classpath.

## Validated

Real round trips end to end for all three providers, run against this
exact Spring Boot server and the matching
[`20_client_springboot`](../../client/20_client_springboot/README.md).

| Provider | Handshake | Result | Last verified |
|---|---|---|---|
| `base` | `/stls/handshake`, fixed dev key | PASS | 2026-12-12 |
| `pqc` | `/stls/pqc/handshake`, real X25519+ML-KEM-768 KEM exchange | PASS | 2026-12-12 |
| `arqit` | no HTTP handshake payload travels the key — resolved via the real Arqit device in-process; still a real HTTP `/stls/handshake` proof exchange and `/ping` round trip | PASS (against the real cloud, via `ArqitIsolatedClassLoader`) | 2026-12-12 |

```
=== 20_springboot core-only bidirectional ping/pong (Java/Spring Boot) — provider=arqit ===
  session established: session_id=ab93eafe-ede4-4463-9cde-1cfd6edf63f7
  sending (c2s): {text=hello from client-springboot (provider=arqit)}
  received (s2c): {text=HELLO FROM CLIENT-SPRINGBOOT (PROVIDER=ARQIT) — ACK FROM SERVER-SPRINGBOOT}
RESULT: PASS
```

### History (issue #110)

`arqit` against the real cloud broke twice after the Arqit SDK v26.06
sync, both now fixed:

1. The jar-stripping approach's logging-binder strip was briefly
   over-broad (stripped `log4j-api-kotlin`'s own API classes, not just
   the competing binder), breaking `arqit` with a `NoClassDefFoundError`
   even before the FIPS gap below. Narrowed, then fully superseded by
   the isolated-classloader rewrite below.
2. The SDK's internal HTTPS client needs a live
   `org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider` at
   runtime, which the jar-stripping approach could never safely put on
   the shared classpath (a 791-class collision with the pinned
   `bcprov-jdk18on:1.87` `pqc` needs). Fixed by the
   `ArqitIsolatedClassLoader` rewrite above, which keeps the FIPS jars
   off the shared classpath entirely instead of trying to strip or gate
   them on it.

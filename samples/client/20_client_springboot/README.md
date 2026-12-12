# 20_client_springboot — Spring Boot client for java/stls-core

Client half of the sample — see
[`samples/server/20_server_springboot/README.md`](../../server/20_server_springboot/README.md)
for the routes, the `ArqitIsolatedClassLoader` rationale, and the full
validation matrix. This half is a **one-shot Spring Boot command-line app**: it
performs one handshake, sends one encrypted ping, verifies the pong,
prints `RESULT: PASS`/`FAIL`, and exits — `WebApplicationType.NONE`
(`ClientApplication.main`), no embedded server of its own.

## What this demonstrates

- `KeySessionProviderFactory.getSessionProvider(GetSessionProviderOptions.of(CLIENT)...)`
  — resolves this side's own session key/kid for `base`/`arqit` (`pqc`
  skips this entirely: `ClientHandshake.performPqcClientHandshake()`
  derives its session key locally via the KEM, no pre-shared key
  needed).
- The resolved `kid` is passed as a **hint**
  (`PerformClientHandshakeOptions.withKid(kid)`) so the server resolves
  the exact same key via `HandshakeRequest.kid` instead of a plain
  "next available" lookup — the same pattern
  `ArqitRealCloudEndToEndTest` (in `java/stls-core` itself) uses, and
  for the same reason: the Arqit provider's key store only tracks the
  single most-recently-delivered key, not a true FIFO, so a blind
  lookup on a busy provider can resolve the wrong one.
- `StlsTransport.encryptJson(Object)` / `decryptJson(Map<String,String>)`
  for the ping/pong payloads — same DIDComm-v2-shaped plaintext message
  envelope (`id`/`type`/`from`/`to`/`created_time`/`body`/`thid`) as
  every other `1x_*_core`/`20_*_springboot` sample; format-compatibility
  exploration only, not real DIDComm crypto.

## Build

Composite build against `java/stls-core`'s source directly, same as
the server — see its README's "Build" section.

```bash
cd samples/client/20_client_springboot
./gradlew build -x test
```

(A Gradle wrapper is committed here too — no system-wide Gradle install
needed.)

## Running

Start the server first (see its README), then:
```bash
cd samples/client/20_client_springboot
KEY_PROVIDER_NAME=base BASE_URL=http://localhost:8301 ./gradlew bootRun
```

`KEY_PROVIDER_NAME=base|pqc|arqit` — must match whatever the server was
started with. For `arqit`, same `ARQIT_SDK_JARS_DIR` requirement as the
server (see its README):
```bash
cd samples/client/20_client_springboot
KEY_PROVIDER_NAME=arqit BASE_URL=http://localhost:8301 \
ARQIT_SDK_JARS_DIR=/path/to/java/stls-core/arqit_sdk \
ARQIT_CLIENT_CONFIG=/path/to/java/stls-core/arqit_sdk/test-devices/client_config.json \
./gradlew bootRun
```

A `base`/`pqc`-only run never sets `ARQIT_SDK_JARS_DIR` and never
touches anything Arqit-related — `build.gradle.kts` has nothing
Arqit-specific in it at all.

## Validated

See the server README's validation table — run against this exact
client. `base`/`pqc`/`arqit` all PASS (last re-verified 2026-12-12,
`arqit` against the real cloud via `ArqitIsolatedClassLoader` — see
issue #110 and the server README's "History" note).

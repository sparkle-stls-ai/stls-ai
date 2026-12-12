# stls-core

Protocol-agnostic cryptographic layer for the STLS ecosystem (Symmetric
Transport Layer Security).

stls-core implements symmetric cryptography, session management, the
proof-of-key-possession handshake, quantum-safe key providers (Arqit
SKA-Platform™ and software-based PQC), and API key authentication — with
no dependency on any specific application protocol. It is the common
foundation shared by stls-a2a (Agent-to-Agent protocol extension) and
stls-mcp (Model Context Protocol extension).

## Why it exists

stls-a2a and stls-mcp encrypt different payloads (A2A JSON-RPC vs. MCP
JSON-RPC) but use identical cryptography, identical session management,
and identical authentication schema. stls-core extracts this common
logic into a package independent of FastAPI or any application
framework — the crypto/session/auth layers work only on bytes and
JSON-serializable dicts. The one exception is the client-side STLS
handshake (`stls_core_client_handshake.py`, behind
`establish_session()`): since issue #5 ("Restrict stls-core's public
API surface") moved it here from stls-mcp, `httpx` is a real runtime
dependency of this package now — needed to actually perform that
handshake's HTTP POST, not just for tests.

## Features

- **Symmetric cryptography**: AES-256-GCM for confidentiality/authentication,
  an additional HMAC-SHA256 over the whole envelope, HKDF-Expand to derive
  distinct AES and HMAC keys from the session key (domain separation).
- **Proof-of-possession handshake**: the session key never travels over
  the wire. Client and server mutually prove they hold the same key via
  an HMAC challenge on a random nonce, keyed by a dedicated HKDF-derived
  proof key and binding `session_id`/`kid`/`protocol`/the declared
  algorithm fields too — not just the nonce — so none of them can be
  altered in transit without invalidating the proof (issue #36). No
  cryptographic material ever transmitted. Dedicated endpoints
  `/stls/handshake` (standard) and `/stls/pqc/handshake` (PQC).
- **LRU+TTL session cache**: in-memory backend (default) or Redis-backed
  for multi-instance deployments. Configurable via `SESSION_CACHE_BACKEND`.
- **Pending identity-presentation challenge cache**: bounded, atomic-pop
  store used by stls-mcp's/stls-a2a's `identity_verifier` gate (issue
  #103). In-memory backend (default) or Redis-backed for multi-replica
  servers (issue #105), configurable via `IDENTITY_CHALLENGE_CACHE_BACKEND`
  — `PendingChallengeCacheFactory.build()`.
- **Long-term handshake identity + version negotiation** (issues
  #99/#106): optional hybrid Ed25519 + ML-DSA-65 signature over the PQC
  handshake transcript, closing a gap the session-key-derived HMAC proof
  alone can't — see "Handshake Identity, Version Negotiation &
  Anti-Replay" below. Opt-in, disabled by default.
- **Anti-replay window** (issue #100): rejects a post-handshake message
  whose IV has already been seen for the same session, within a
  configurable time window. In-memory (default) or Redis-backed for
  multi-replica servers, `AntiReplayWindowFactory.build()`. Opt-in,
  disabled by default.
- **Interchangeable key providers**: three options with a common
  interface — `base` (fixed key, for development/test/CI), `arqit_py`
  (Arqit SKA-Platform™ via the native Python SDK, quantum-safe key
  exchange via QKD), and `pqc` (hybrid X25519 + ML-KEM-768, software-based
  quantum-safe, redistributable, no dependency on external services).
- **`establish_session()`/`resolve_transport()`** (`stls_core_session_establish.py`):
  the public, non-leaking way to get a ready `StlsTransport` for an
  arbitrary caller-defined `base_url`/`target_key` — `establish_session()`
  resolves the key AND performs the STLS handshake in one call (used by
  stls-mcp, whose wire protocol always does a handshake round trip);
  `resolve_transport()` resolves + builds the transport with NO
  handshake (used by stls-a2a's base/arqit_py path, which has none). The
  raw key never leaves either function. Both share one internal
  per-`target_key` async lock plus a per-call `config_path` override for
  `arqit_py` — lets one process hold distinct `arqit_py` device
  identities for different remote counterparts instead of being limited
  to a single device/config per process. (`KeySessionResolver` itself is
  the internal implementation detail behind both — not part of the
  public API since issue #5, "Restrict stls-core's public API surface".)
- **API key authentication**: two composable levels. `AuthConfig`
  (static, in-memory, timing-safe) for quick tests and small deployments
  with no infrastructure — shared by stls-a2a and stls-mcp, not
  duplicated. `ApiKeyManager` (enterprise) with `KeyRecord`,
  interchangeable loaders (static/file/postgres), an optional Redis
  cache with background refresh and a revocation set — takes priority
  over `AuthConfig` when both are configured.

## Installation

```bash
cd python/stls-core
uv venv
source .venv/bin/activate
uv pip install -e ".[dev]"
```

### Available extras

| Extra | Contents | When to install it |
|---|---|---|
| (base) | `cryptography`, `pydantic`, `python-dotenv`, `httpx` | always — the minimum needed to use the package (`httpx` since issue #5, for the client-side handshake) |
| `redis` | `redis>=7.4.0` | if `SESSION_CACHE_BACKEND=redis` |
| `postgres` | `asyncpg>=0.31.0` | if `AUTH_LOADER_BACKEND=postgres` |
| `arqit_py` | Arqit SKA-Platform™ wheels (proprietary, not redistributable) | only if `KEY_PROVIDER_NAME=arqit_py` |
| `pqc` | `liboqs-python` | only if `KEY_PROVIDER_NAME=pqc` |
| `dev` | `pytest`, `pytest-asyncio`, `pytest-cov`, `fastapi`, `uvicorn`, `fakeredis` | development and testing (`httpx` moved to the base dependencies) |

```bash
# Crypto/auth only, no Redis or Arqit dependency
uv pip install -e "."

# With Redis cache
uv pip install -e ".[redis]"

# With ApiKeyManager Postgres backend
uv pip install -e ".[postgres]"

# With the PQC provider (X25519 + ML-KEM-768, requires liboqs-python)
uv pip install -e ".[pqc]"

# With Arqit SKA-Platform (proprietary wheels, not on PyPI)
uv pip install -e ".[arqit_py]" \
  --find-links arqit_wheels/arqit-skaplatform-common/ \
  --find-links arqit_wheels/arqit-skaplatform-policy/ \
  --find-links arqit_wheels/arqit-skaplatform-registration/ \
  --find-links arqit_wheels/arqit-skaplatform-provisioning/ \
  --find-links arqit_wheels/arqit-skaplatform-mqtt-common/ \
  --find-links arqit_wheels/arqit-skaplatform-peering/ \
  --find-links arqit_wheels/arqit-skaplatform-monitoring/
```

The Arqit SKA-Platform™ wheels are proprietary and not redistributable.
They must be obtained directly from Arqit and are not included in this
repository (excluded via `.gitignore`).

**liboqs version alignment**: the `liboqs-python` version (the Python
wrapper) must match the `liboqs` C library installed on the system. A
mismatch causes an `AttributeError` at import time. PyPI only hosts the
most recent versions; if the system has an older C library, build
`liboqs` from source at the matching tag with `BUILD_SHARED_LIBS=ON`.
Verify with:

```bash
python -c "import oqs; kem = oqs.KeyEncapsulation('ML-KEM-768'); print('OK')"
```

**Arqit `arqit_py` — SERVER and CLIENT must run in separate OS
processes.** This is a hard requirement, not a style preference: running
both roles of the same device pair inside one Python process makes the
real bilocation key exchange fail with `401 NotAuthorizedException` from
Arqit's own backend (confirmed with a controlled A/B — identical config,
identical device pair, only variable being same-process vs
two-processes; full write-up in
[`sidecar/ARQIT_PEERING_NOTES.md`](./sidecar/ARQIT_PEERING_NOTES.md)).
It doesn't matter whether that single process is your own code calling
`KeyProviderClientArqitPy`/`KeyProviderServerArqitPy` directly, or a
sidecar process serving both an RPC "SERVER" and "CLIENT" session (as
`sidecar/arqit_sidecar.py` currently can, for provider-agnostic sessions —
do not point that configuration at `arqit_py` with both roles active
until its process model is adjusted for this constraint).

The correct pattern is simply: two independent `python` processes, one
per role — exactly what `stls-mcp`'s `tests/vault_server.py` +
`tests/vault_client.py` already do. The runnable, executable
documentation of this constraint lives in
[`tests/test_arqit_py_real_peering.py`](./tests/test_arqit_py_real_peering.py),
which covers three scenarios against the real Arqit cloud:

- the correct pattern (SERVER + CLIENT as two real subprocesses) —
  and not just "the key exchange succeeds": it runs the full round trip
  with real `stls_core` primitives — `perform_handshake()` /
  `verify_handshake_proof()` (proving the two independently-obtained
  keys are byte-identical, not just "both present") and a real
  `StlsTransport` AES-256-GCM encrypt/decrypt round trip;
- the same full round trip repeated against **one long-running SERVER
  serving multiple sequential CLIENTs** — the real production shape
  (a long-lived service, many separate handshakes over its lifetime),
  asserting every `kid`/`session_id` comes out distinct;
- the anti-pattern (both roles in the test's own process), which must
  fail.

Like other `arqit_py` E2E tests in this project, it requires a real,
already provisioned Arqit device pair (`ARQIT_PY_CLIENT_CONFIG`/
`ARQIT_PY_SERVER_CONFIG` pointing at existing config files) and skips
automatically otherwise — it does not run in CI.

**`KEY_SESSION_PORT`/`KEY_SESSION_HOST` are ignored by `arqit_py`.**
`KeyProviderArqitPy.create_provider_client(host, port, options)` and
`create_provider_server(port, options)` accept these arguments for API
uniformity with the other providers (`base`, `pqc`) but never read them —
see `providers/stls_core_providers_arqit_py.py`. The real peer
address/port always comes from the JSON pointed at by
`ARQIT_PY_CLIENT_CONFIG`/`ARQIT_PY_SERVER_CONFIG`
(`SOCKET_RECEIVER_IP_ADDRESS`/`PORT` on the client side,
`SOCKET_LISTENING_PORT` on the server side). `ARQIT_PY_TRANSPORT`
(`"socket"` default | `"mqtt"`) is symmetric — read the same way on both
sides via `_get_transport()` — and must agree between client and server
and with the matching `SOCKET_*`/`MQTT_*` fields in their configs.

One `ARQIT_PY_SERVER_CONFIG` is enough for a server that peers with many
different clients (one device identity, many incoming peerings). The
client side used to be the opposite by construction: `ARQIT_PY_CLIENT_CONFIG`
is one device/peer config per process, with no way to override it per
call. `create_provider_client()`/`create_provider_server()` now also
accept `options["config_path"]`, taking priority over the env var — a
caller holding several device configs (e.g. `stls-a2a`'s
`SecureSessionManager(arqit_client_configs={...})`) can pass a different
one per call instead of being limited to the single process-wide env var.
Validated end-to-end against the real Arqit SDK for N *different*
client identities in one process, both sequentially and under genuine
concurrency (`asyncio.gather`/real OS threads) — see the `arqit_py`
section of
[`stls-a2a/README.md`](../stls-a2a/README.md#current-limitations-and-notes)
for the full write-up, including the process-wide serialization lock
this required inside the provider itself to make concurrent use safe.

**Sharing ONE `arqit_py` device across horizontally-scaled replicas
(issue #38).** Confirmed directly that two independent processes
calling `authenticate_device()` for the SAME device identity at
once — even sequentially, not just concurrently — can lock the device
out entirely on the real Arqit cloud, requiring a manual
deregister/re-register to recover. Two pieces close this:

- **`ARQIT_PY_DEVICE_ROLE=consumer`**: set on a replica that should
  only resolve session keys an `owner` process elsewhere already put
  in the shared Redis-backed store (`KEY_STORE_BACKEND=redis`
  required), never authenticating the device itself. Read inside
  `KeySessionProviderFactory.get_session_provider()`, so every caller
  built on it (`stls-a2a`, `stls-mcp`, the Node sidecar) gets this for
  free with no code changes. Default (`ARQIT_PY_DEVICE_ROLE` unset, or
  `"owner"`) is unchanged.
- **A device-level owner lock**
  (`ArqitKeyStoreFactory.build_owner_lock_store()`), claimed by both
  `KeyProviderServerArqitPy.start()` and
  `KeyProviderClientArqitPy.start()` before touching the SDK at all —
  a second independent process authenticating the same device fails
  fast with a clear error instead of repeating the incident above.

For the actual "one owner, N consumers" topology,
[`sidecar/arqit_device_agent.py`](./sidecar/arqit_device_agent.py) is
a standalone process whose only job is to own the device and feed
Redis — no HTTP/A2A/MCP serving of its own, with `/healthz`/`/livez`
for Kubernetes probes. See
[`samples/server/16_server_device_agent/README.md`](../../samples/server/16_server_device_agent/README.md)
for a runnable end-to-end demo (one device-agent + two consumer
`server.py` replicas) and `ARQIT_PY_OWNER_LOCK_TTL` in
`providers/stls_core_providers_keystore.py`'s own module docstring for
the lock's exact Redis layout.

## Client-Side HTTP Retries

`perform_client_handshake()`/`perform_pqc_client_handshake()` — the two
HTTP call sites `establish_session()` uses for **every** key provider
(`base`, `arqit_py`, `pqc` alike) — retry a transient *infrastructure*
failure: a connection error, or an HTTP 502/503/504, the signature of a
target still cold-starting (e.g. a Cloud Run instance scaled to zero).
A 4xx or any other 5xx is never retried — it's not a "come back in a
second" error. `stls-a2a`'s `SecureA2ATransportAdapter`/`A2AClient` and
`stls-mcp` share this exact policy (imported from here, not
duplicated), so the behavior and env vars below are the same
everywhere in the stack.

| Variable | Default | Purpose |
|---|---|---|
| `STLS_HTTP_RETRY_ATTEMPTS` | 2 | extra attempts after the first one. `0` disables retrying entirely. |
| `STLS_HTTP_RETRY_BACKOFF_SECONDS` | 1.0 | linear backoff unit: the Nth retry waits `N × this many seconds`. |

See `stls_core_http_retry.py` for the policy itself
(`request_with_retry`/`send_with_retry`/`stream_with_retry` — the last
two reused by `stls-a2a` for its own non-handshake, message-send call
sites; this package's own handshake only needs `request_with_retry`,
since it isn't a streaming call).

**Known limitation — does *not* cover `arqit_py`'s own device
authentication.** `KeyProviderClientArqitPy.start()`/
`KeyProviderServerArqitPy.start()` call into the vendored, closed-source
Arqit SDK's `authenticate_device()`, which goes over that SDK's own
synchronous `requests` calls with a fixed 15s timeout and no retry of
its own — a fundamentally different transport from the async `httpx`
calls this section's policy retries, and one this project doesn't
control the source of. A device-identity-level cold start there is not
retried by anything in this codebase today. See the `arqit_py` notes
under "Available extras" above for the existing (separate) concurrency/
locking mitigations already built around that SDK.

## Handshake Identity, Version Negotiation & Anti-Replay (issues #99, #106, #100)

Three related, independently opt-in hardenings of the PQC handshake and
the encrypted traffic that follows it — all disabled by default, zero
behavior change for an existing deployment until explicitly configured.

**#99/#106 — long-term handshake identity + version negotiation.** The
PQC handshake's existing HMAC proof (`compute_handshake_proof()`) only
shows the client and server derived the *same* session key — it says
nothing about *which* server, so a two-sided MITM running its own
honest KEM exchange independently with each real peer is otherwise
undetectable. `perform_pqc_handshake()`/`perform_pqc_client_handshake()`
now additionally:
  - negotiate a protocol version (`PQCHandshakeRequest.supported_protocols`,
    highest common version between client and server, fails closed —
    `PQCHandshakeError` — on no overlap; an old pre-#106 client that
    never sends this field is treated as supporting only its legacy
    `protocol` value, never silently upgraded);
  - if a signing/trusted key is configured on the respective side, sign/
    verify the handshake transcript with a long-term **hybrid Ed25519 +
    ML-DSA-65** identity key (`stls_core_handshake_identity.py`) — static
    pinned keys, same spirit as SSH host-key pinning, since `stls-core`
    cannot depend on `stls-identity`'s trust registry without a
    dependency cycle. `STLS_HANDSHAKE_IDENTITY_REQUIRED=true` makes a
    missing/invalid signature fail the handshake outright instead of
    silently proceeding unauthenticated — flip it only once every peer
    is upgraded.

**#100 — anti-replay window.** Rejects a post-handshake encrypted
message whose IV (already random and unique per message — required for
AES-256-GCM's own security) has already been seen, within a bounded
time window, for the same `session_id`. Deliberately *not* a new
sequence-number field: that would need a wire-format change and a
counter some single authority increments atomically, but a
`StlsTransport` can be reconstituted from shared derived keys on more
than one server replica (issue #20), and two replicas independently
incrementing their own local counter could both assign the same
sequence number to two distinct, legitimate messages. Tracking the
IV needs no new field and no cross-replica coordination for
*generating* values — only for *checking* them, which
`RedisAntiReplayWindow`'s atomic `SET NX EX` already does in one round
trip. See `stls_core_anti_replay.py` for the full design note. `stls-mcp`
and `stls-a2a` each expose an `anti_replay=` parameter
(`create_secure_mcp_app()`/`create_secure_a2a_endpoint()`) — pass
`AntiReplayWindowFactory.build()` to enable; `None` (default) is a no-op.
The in-memory backend is `STLS_ANTI_REPLAY_CACHE_MAX`-bounded (LRU);
under sustained load above that cap, entries get evicted before their
TTL actually expires — a throttled warning is logged when that happens,
since it means the effective replay-protection window is shrinking
below `STLS_ANTI_REPLAY_WINDOW_SECONDS`. Raise the cap, or switch to
`RedisAntiReplayWindow` (no artificial cap), if that warning appears.

## Configuration

Copy `.env.example` to `.env` and adjust the values. Main variables:

```bash
# Key provider: "base" (dev/test) | "arqit_py" (QKD, production) | "pqc" (software quantum-safe)
KEY_PROVIDER_NAME=base

# Session cache: "memory" (default, single instance) | "redis" (multi-instance)
SESSION_CACHE_BACKEND=memory

# API key authentication
AUTH_LOADER_BACKEND=static      # "static" | "file" | "postgres"

# Session limits
STLS_SESSION_CACHE_MAX=256      # max SessionCache size (memory backend only)
STLS_SESSION_TTL=3600           # session idle TTL (seconds)

# Identity-presentation challenge cache: "memory" (default, single
# instance) | "redis" (multi-replica servers, issue #105)
IDENTITY_CHALLENGE_CACHE_BACKEND=memory

# Handshake long-term identity (issues #99/#106) — unset: disabled, "1.0" negotiated
STLS_HANDSHAKE_IDENTITY_SIGNING_KEY_ED25519=   # server-side
STLS_HANDSHAKE_IDENTITY_TRUSTED_KEY_ED25519=   # client-side

# Anti-replay window (issue #100) — enabled only if the caller passes
# AntiReplayWindowFactory.build() as anti_replay= explicitly
STLS_ANTI_REPLAY_BACKEND=memory                # memory (default) | redis
```

See `.env.example` for the full list, organized into 12 sections (Key
Provider, Arqit, Session Cache, Auth, Redis, PostgreSQL, Symmetric Key
Store, Session Store, Encryption at Rest, Identity Challenge Cache,
Handshake Long-Term Identity + Version Negotiation, Anti-Replay Window).

## Testing

```bash
uv pip install -e ".[dev]"
pytest
```

Real crypto/session-cache/provider/auth logic, no stubs for the parts
that matter. `fakeredis` (included in the `dev` extra) stands in for
Redis in the keystore/session-cache tests — no real server needed for
the default run. A few `test_arqit_py_*_real.py` / `test_pqc.py` cases
are skipped automatically (`skipif`) when the `[arqit_py]` wheels or
`liboqs-python` aren't installed.

Runs automatically on every push/PR via
[`python-tests.yml`](../../.github/workflows/python-tests.yml) (this
package's own suite), and again as a release gate before publishing
via [`publish-python.yml`](../../.github/workflows/publish-python.yml).
[`stls-core-node-interop.yml`](../../.github/workflows/stls-core-node-interop.yml)
separately covers cross-language compatibility with `node/stls-core`
(Redis + Postgres service containers, real `liboqs`).

## License

Dual-licensed under the [GNU AGPLv3](LICENSE) and a
[commercial license](LICENSE-COMMERCIAL.md), consistent with `stls-a2a`
and `stls-mcp`. The Arqit SKA-Platform™ wheels remain subject to the
proprietary Arqit license.

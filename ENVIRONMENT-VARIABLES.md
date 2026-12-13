# Environment Variables Guide

A census of the environment variables read by the seven dual-licensed
packages (`python/`, `node/` — see [`README.md#licensing`](README.md#licensing))
and by `java/stls-core`. It does not cover `samples/`, whose `.env`/
`.env.example` files wire additional, deployment-specific variables of
their own (DB DSNs, agent hostnames, ports, etc.) — see each sample's
own README for those.

Variables that are always set together (e.g. a backend selector plus
its Redis URL and namespace) are grouped into one row.

**Side** says who reads the variable: **Server** (the party accepting
connections / verifying a caller), **Client** (the party initiating a
call), or **Both** (either role reads it, depending on deployment —
in STLS, "client" and "server" are roles per connection, not fixed
identities).

Legend for **Package / Language**: `core` = `stls-core`, `identity` =
`stls-identity`, `a2a` = `stls-a2a`, `mcp` = `stls-mcp`. A bare
language name (Python/Node/Java) means all three ports share the exact
variable name; otherwise each language is listed separately. `stls-a2a`
is Python-only (no `node`/`java` port exists yet); `java` currently
only ports `stls-core`.

## 1. Pure configuration

Identifiers, connection strings and feature selection — no
performance or security tradeoff attached to the value itself.

| Variable(s) | Package / Language | Side | Essential purpose |
|---|---|---|---|
| `KEY_PROVIDER_NAME` | core — Python/Node/Java | Both | Selects the key provider: `base` (static/dev), `pqc` (hybrid X25519+ML-KEM-768), or `arqit`. |
| `KEY_SESSION_PORT` | core — Python/Node/Java | Both | Port the local Arqit key-session sidecar/process listens on. |
| `ARQIT_PY_CLIENT_CONFIG` / `ARQIT_PY_SERVER_CONFIG` / `ARQIT_PY_DEVICE_ROLE` / `ARQIT_PY_TRANSPORT` | core — Python | Both | Arqit SKA-Platform SDK config file paths, device role, and transport mode. |
| `ARQIT_SIDECAR_SOCKET[_CLIENT\|_SERVER]` / `ARQIT_SIDECAR_TOKEN[_CLIENT\|_SERVER]` | core — Node | Both | Node's Arqit sidecar: Unix socket path and auth token, per role (client/server use separate sockets). |
| `ARQIT_CLIENT_CONFIG` / `ARQIT_SERVER_CONFIG` / `ARQIT_TRANSPORT` / `ARQIT_SDK_JARS_DIR` | core — Java | Both | Java equivalent of the Python config vars above, plus the local directory holding the proprietary Arqit SDK jars. |
| `AUTH_LOADER_BACKEND` / `AUTH_KEYS_FILE` / `AUTH_PG_DSN` / `SF_API_KEYS_TABLE` | core — Python/Node/Java | Server | Where API keys are loaded from (`file` or `postgres`) and which DSN/table. |
| `GOVERNING_AUTHORITY_DID` / `GOVERNING_AUTHORITY_HOST` / `GOVERNING_AUTHORITY_AGENT_ID` | identity — Python/Node (read inside `request_presentation_verifier_from_env()`/`load_identity_presenter()`) | Server | The issuing Authority's own DID/host/agent-id, used to resolve its trusted signing key. `IDENTITY_AUTHORITY_ID`/`STATUS_LIST_PUBLISH_URL` are a `samples/server/sofia-admin` convention, not read by the package itself — out of this guide's scope (see intro). |
| `IDENTITY_PG_DSN` / `IDENTITY_PG_DID_TABLE` / `IDENTITY_PG_STATUS_LIST_TABLE` / `TRUST_REGISTRY_PG_TABLE` | identity — Python/Node | Both | Postgres connection for the DID Document store and the Trust Anchor Registry — read both when issuing/verifying and when an agent resolves its own current (post-rotation) key. |
| `BASE_URL` | a2a — Python | Server | Public base URL used for absolute agent-card/registry URLs (e.g. behind a proxy or Cloud Run). |
| `AG_DOWNLOAD_BASE_URL` / `DB_HOST` / `DB_PORT` / `DB_SERVICE` / `DB_USER` / `DB_PSW` | a2a — Python | Server | Oracle Wallet connection for the optional `csv_key` credential-download tool. |
| `SF_AGENTS_TABLE` | a2a — Python (there is no `node/stls-a2a`) | Server | Postgres table backing the agent registry (liveness/heartbeat records). |
| `MEMORY_MAX_TURNS` | a2a — Python | Server | How many past conversation turns a framework adapter keeps in context. |
| `REDIS_URL` | core — Python/Node; a2a — Python (no `node/stls-a2a`) | Server | Generic fallback Redis URL for the auth store / task store when their own dedicated `*_REDIS_URL` isn't set. |
| `REDIS_KEY_PREFIX` | a2a — Python | Server | Namespace prefix for task-store Redis keys. |

## 2. Performance

TTLs, cache sizes, polling/heartbeat cadence, retry/backoff — tuning
knobs for throughput and latency, not security.

| Variable(s) | Package / Language | Side | Essential purpose |
|---|---|---|---|
| `SESSION_CACHE_TTL` (alias `STLS_SESSION_TTL`) / `STLS_SESSION_CACHE_MAX` | core — Python/Node/Java | Server | Session idle-TTL (seconds) and max sessions kept in the in-memory cache. |
| `AUTH_KEY_TTL` / `AUTH_REFRESH_INTERVAL` | core — Python/Node/Java | Server | API-key cache entry TTL and background refresh interval. |
| `KEY_STORE_PENDING_TTL` / `KEY_STORE_SESSION_TTL` / `KEY_STORE_POLL_INTERVAL` / `ARQIT_PY_OWNER_LOCK_TTL` | core — Python/Java (Node: n/a, uses the sidecar instead, see §1) | Both | Timing of the Arqit pending→ready key handoff (Redis-backed key store). |
| `STLS_IDENTITY_CHALLENGE_CACHE_MAX` / `STLS_IDENTITY_CHALLENGE_TTL_SECONDS` (Node: `IDENTITY_CHALLENGE_TTL_MS` — **unit differs, seconds vs ms**) | core — Python/Node | Server | Size and TTL of the pending-challenge cache used during the identity handshake. |
| `STLS_ANTI_REPLAY_CACHE_MAX` | core — Python/Node/Java | Server | Max entries kept in the in-memory anti-replay window. |
| `STATUS_CACHE_TTL` | identity — Python/Node (issue #84) | Server | How long a revocation-status check result is cached before re-fetching (default 60s, clamped below the MRI — see §4). |
| `TASK_STORE_TTL_SECONDS` / `TASK_STORE_CLEANUP_ENABLED` / `TASK_STORE_CLEANUP_INTERVAL` | a2a — Python | Server | A2A task retention and the background cleanup sweep. |
| `SF_HEARTBEAT_INTERVAL` / `SF_LIVENESS_THRESHOLD` | a2a — Python | Server | Agent-registry heartbeat cadence and the staleness window before an agent is considered dead. |
| `STLS_SSE_HEARTBEAT_SECONDS` | a2a — Python | Server | Keep-alive cadence for streaming (SSE) responses. |
| `STLS_HTTP_RETRY_ATTEMPTS` / `STLS_HTTP_RETRY_BACKOFF_SECONDS` | core — Java only (Python/Node: no built-in retry at this layer) | Client | Retry count and backoff for outbound HTTP calls during the handshake. |

## 3. Horizontal scalability (multi-replica / shared state)

Backend selection (`memory` vs `redis`) plus the connection details
that go with it — what lets several stateless replicas of the same
service share cache/session state instead of each seeing its own.

| Variable(s) | Package / Language | Side | Essential purpose |
|---|---|---|---|
| `SESSION_CACHE_BACKEND` + `SESSION_CACHE_REDIS_URL` + `SESSION_CACHE_REDIS_NAMESPACE` | core — Python/Node/Java | Server | `memory` (default, single replica) or `redis` (shared across replicas) for the post-handshake session cache. |
| `KEY_STORE_BACKEND` + `KEY_STORE_REDIS_URL` + `KEY_STORE_REDIS_NAMESPACE` | core — Python/Java | Both | Same choice for the Arqit pending/ready key-handoff store. |
| `IDENTITY_CHALLENGE_CACHE_BACKEND` + `IDENTITY_CHALLENGE_CACHE_REDIS_URL` + `IDENTITY_CHALLENGE_CACHE_REDIS_NAMESPACE` | core — Python/Node | Server | Same choice for the identity-handshake pending-challenge cache. |
| `STLS_ANTI_REPLAY_BACKEND` + `STLS_ANTI_REPLAY_REDIS_URL` + `STLS_ANTI_REPLAY_REDIS_NAMESPACE` | core — Python/Node/Java | Server | Same choice for the anti-replay window. |
| `AUTH_REDIS_NS` + `AUTH_REFRESH_DISTRIBUTED` | core — Python/Node/Java | Server | API-key cache Redis namespace, plus leader-election-style refresh so replicas don't all refresh independently. |
| `IDENTITY_KEYSTORE_BACKEND` + `IDENTITY_KEYSTORE_REDIS_URL` + `IDENTITY_KEYSTORE_REDIS_NAMESPACE` | identity — Python/Node | Both | `memory` or `redis` for an agent's own Ed25519 signing-key store. |
| `IDENTITY_CREDENTIAL_CACHE_BACKEND` + `IDENTITY_CREDENTIAL_CACHE_REDIS_URL` + `IDENTITY_CREDENTIAL_CACHE_REDIS_NAMESPACE` | identity — Python/Node | Both | Same choice for an agent's own cached Identity Credential (issue #45). |
| `OPERATIONAL_CREDENTIAL_CACHE_BACKEND` + `OPERATIONAL_CREDENTIAL_CACHE_REDIS_URL` + `OPERATIONAL_CREDENTIAL_CACHE_REDIS_NAMESPACE` | identity — Python/Node | Both | Same choice for Operational Credentials an agent received via delegation (issue #54). |
| `STATUS_CACHE_BACKEND` + `STATUS_CACHE_REDIS_URL` + `STATUS_CACHE_REDIS_NAMESPACE` | identity — Python/Node (issue #84) | Server | Same choice for the revocation-status cache — `memory` already lets an issuer and a verifier sharing one process evict/hit the same cache; `redis` is needed only across replicas/processes. |
| `STATUS_LIST_REDIS_URL` | identity — Python/Node | Server | Shared fallback Redis URL the three identity caches above use when their own dedicated URL isn't set. |
| `TASK_STORE_BACKEND` | a2a — Python | Server | `memory`, `redis`, or `postgres` for the A2A task store. |

## 4. Protocol hardening (security)

Variables that change a security guarantee the protocol makes — never
tune these purely for performance without re-reading what they
actually protect.

| Variable(s) | Package / Language | Side | Essential purpose |
|---|---|---|---|
| `STLS_CORE_ATREST_KEY` | core — Python/Node/Java | Both | Base64 32-byte key (KEK): AES-256-GCM-seals session/key-store Redis payloads at rest (issue #20). Unset = stored in the clear. |
| `SESSION_KEY_MAX_AGE_SECONDS` | core — Python/Node/Java | Server | Forces session-key rotation past an absolute age, independent of (and in addition to) the idle TTL (§2). |
| `STLS_ANTI_REPLAY_WINDOW_SECONDS` | core — Python/Node/Java | Server | Size of the replay-detection window (issue #100) — too small weakens replay protection, too large wastes memory. |
| `STLS_HANDSHAKE_IDENTITY_REQUIRED` | core — Java only (Python/Node: same feature, wired via constructor args, not env) | Server | Rejects a handshake whose peer doesn't present a long-term identity signature (issues #99/#106). |
| `STLS_HANDSHAKE_IDENTITY_SIGNING_KEY_ED25519` / `_MLDSA` | core — Java only | Both | The local long-term key(s) used to sign this party's own handshake identity — either side can be configured to present one. |
| `STLS_HANDSHAKE_IDENTITY_TRUSTED_KEY_ED25519` / `_MLDSA` | core — Java only | Both | The peer's long-term public key(s), pinned for verifying its handshake identity — read by whichever side is configured to verify. |
| `REQUIRE_IDENTITY_PRESENTATION` | identity — Python/Node (read inside `request_presentation_verifier_from_env()`; `a2a`/`mcp` only call that function, they never read the variable themselves) | Server | Turns on the optional DID/VC identity-presentation gate (off by default — issue #15/#45). |
| `IDENTITY_STATUS_LIST_MRI_SECONDS` *(documented, not wired up yet)* | identity — Python/Node | Server | Maximum Revocation Interval: a revocation-status check older than this is rejected fail-closed. Currently a hardcoded `MRI_SECONDS = 300` constant in both languages — this name is reserved in `.env.example` but **not actually read from the environment** in the current code. |
| `STATUS_LIST_ALLOW_INSECURE_LOOPBACK` | identity — Python | Server | Narrow, dev-only bypass of the SSRF guard on the status-list fetch — only lifts the loopback leg, only over plain `http`. Never set in production. |

## Notes

- Any `*_TTL`/`*_CACHE_MAX`/`*_BACKEND` naming inconsistency across
  languages (e.g. `STLS_IDENTITY_CHALLENGE_TTL_SECONDS` vs Node's
  `IDENTITY_CHALLENGE_TTL_MS`) is called out inline above — check the
  unit, not just the name, when porting a `.env` between languages.
- Every `*_CACHE_BACKEND`/`*_STORE_BACKEND` defaults to `memory`
  unless stated otherwise — nothing in §3 needs to be set at all for a
  single-replica/dev deployment.
- `samples/` deployments layer their own `.env`/`.env.example` on top
  of the variables above — see each sample's own README/`env.example`
  for sample-specific wiring (ports, sample Postgres tables, demo
  agent hostnames, etc.), not duplicated here.

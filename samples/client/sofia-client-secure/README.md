# Sofia Client — Secure

React + TypeScript chat client for A2A agents that require **encrypted transport**.  
All outbound agent calls are routed through a Python microservice (`secure_transport.py`) that wraps `SecureA2ATransportAdapter` from `stls_a2a`.

> This project is a security-hardened fork of **sofia-client**.  
> Do **not** mix the two: sofia-client calls agents directly; sofia-client-secure never does.

---

## Architecture

```mermaid
flowchart LR
    B["Browser"] --> SPA["React SPA\n(:5173 dev / served by Express in prod)"]
    SPA -->|"POST /api/proxy/send|stream"| EX["Express backend (Node.js)\n:3000 / :8080"]
    EX -->|"resolves agent URL from DB + agent card\n(prefers secureUrl)\nPOST /secure/send|stream"| PY["Python secure transport service\n:8090"]
    PY --> AD["SecureA2ATransportAdapter"]
    AD -->|"encrypted A2A call"| AG["Agent"]
```

### Key differences from sofia-client

| | sofia-client | sofia-client-secure |
|---|---|---|
| Agent calls | Direct `fetch()` from Node.js | Via Python `SecureA2ATransportAdapter` |
| Agent card field used | `url` | `secureUrl` (falls back to `url`) |
| Streaming | Native SSE relay | Python wraps response as SSE events |
| Extra dependency | — | Python 3.11+, stls_a2a, FastAPI |

---

## Prerequisites

- **Node.js 20+**
- **Python 3.11+**
- **stls_a2a** package installed (see below)
- **PostgreSQL 14+** (production mode only)
- **Redis** — optional (`SESSION_CACHE_BACKEND=memory` is the default and needs none). Required when `SESSION_CACHE_BACKEND=redis`, so key sessions survive across container instances/restarts (Cloud Run) instead of living in process memory; also used by stls_a2a agent servers for task store / auth cache.
- The **key-exchange sidecar** running on `KEY_SESSION_HOST:KEY_SESSION_PORT`
  for the `base`/`arqit_py` providers (pure Python, no JVM needed) — not
  required for `pqc`, which performs its own lazy KEM handshake instead

---

## Quick start — development

### 1. Install Python dependencies (includes stls_a2a)

`stls_a2a` is installed straight from PyPI (see `python/requirements.txt`).
Install everything with a single command from the project root:

```bash
pip install -r python/requirements.txt
```

### 3. Install Node.js dependencies

```bash
npm install
```

### 4. Configure environment

```bash
cp .env.example .env
# edit .env — at minimum set DB_* and SECURE_TRANSPORT_* vars
```

### 5. Start the key-exchange sidecar

Follow the instructions in the `stls-a2a` project to start the key provider on `KEY_SESSION_HOST:KEY_SESSION_PORT`.

### 6. Start the Python secure transport service

```bash
python python/secure_transport.py
# → listening on http://localhost:8090
# → GET http://localhost:8090/health  → {"ok":true,"active_sessions":0}
```

### 7. Start the Express backend

```bash
npm run dev:server
# → http://localhost:3000
```

### 8. Start the React dev server

```bash
npm run dev
# → http://localhost:5173
```

### Alternative: steps 6-8 in one command

`scripts/dev-all.sh` starts the Python secure transport service, the
Express backend, and the React dev server together, in one terminal:

```bash
npm run dev:all      # or: bash scripts/dev-all.sh
```

Ctrl+C stops all three. If it was started in the background instead
(no terminal to Ctrl+C in), stop it with:

```bash
npm run stop:all     # or: bash scripts/stop-all.sh
```

Doesn't start the key-exchange sidecar (step 5) — only needed for
`KEY_PROVIDER_NAME=base`/`arqit_py`, not `pqc`.

---

## Environment variables

### Node.js / Express

| Variable | Default | Description |
|---|---|---|
| `VITE_MODE` | `production` | `debug` or `production` UI mode |
| `VITE_AUTH_MODE` | `none` | `none`, `user`, `app`, or `saml`. **`none` = no login at all**: anyone reaching the URL can use every configured agent (the server adds their API keys) and `/api/suggestions`. Use it only on an internal network or behind another auth layer (IAP, VPN, reverse-proxy auth); the server logs a warning at startup when `NODE_ENV=production` and the mode is `none`. `saml` = real SSO against an external IdP — see "SAML v2 SSO" below. |
| `VITE_BASE` | `/` \| `/a/` \| … | Base path when served under a sub-path (e.g. `/a/`). Must end with `/`. **Build-time** — pass as `--build-arg VITE_BASE=/a/` in Docker. Must match `BASE_PATH`. |
| `PORT` | `3000` | Express listen port |
| `NODE_ENV` | `development` | `development` or `production` |
| `BASE_PATH` | `` \| `/a` | Runtime base path prefix. Set to the same path as `VITE_BASE` (without trailing slash). Required when behind a path-based load balancer. |
| `SESSION_SECRET` | *(required in prod)* | Express session secret |
| `SESSION_TIMEOUT_MINUTES` | `30` | Session inactivity timeout |
| `FRAME_ANCESTORS` | *(empty)* | Space-separated origins allowed to embed the app in an `<iframe>` (CSP `frame-ancestors`). Empty/unset = no restriction, any site can embed the app. Set to restrict to known integrator origins — see `server/src/middleware/securityHeaders.ts`. |
| `DB_HOST` | `localhost` | PostgreSQL host |
| `DB_PORT` | `5432` | PostgreSQL port |
| `DB_NAME` | `sofia` | PostgreSQL database |
| `DB_USER` | `postgres` | PostgreSQL user |
| `DB_PASSWORD` | *(empty)* | PostgreSQL password |
| `SECURE_TRANSPORT_URL` | `http://localhost:8090` | URL of the Python service |

> `VITE_*` variables are **build-time** — they are compiled into the JavaScript bundle by Vite. Runtime variables
> (`BASE_PATH`, `DB_*`, `SESSION_SECRET`, `PORT`) are read by the Express server at startup.
>
> **Base path pairing**: `VITE_BASE` and `BASE_PATH` must always be set together.
> `VITE_BASE=/a/` → assets served at `/a/assets/…` and API calls go to `/a/api/…`.
> `BASE_PATH=/a` → Express mounts routes at `/a/api/…`.

### Python secure transport service

| Variable | Default | Description |
|---|---|---|
| `SECURE_TRANSPORT_PORT` | `8090` | Port the Python service binds to |
| `SECURE_TRANSPORT_HOST` | `0.0.0.0` | Bind address |
| `KEY_SESSION_PORT` | `8081` | Key-exchange sidecar port |
| `KEY_SESSION_HOST` | `localhost` | Key-exchange sidecar host |
| `KEY_PROVIDER_NAME` | `base` | `base`, `arqit_py`, or `pqc` |
| `ARQIT_PY_CLIENT_CONFIG` | *(unset)* | Path to Arqit SKA-Platform client config JSON (`arqit_py` only) |
| `ARQIT_PY_SERVER_CONFIG` | *(unset)* | Path to Arqit SKA-Platform server config JSON (`arqit_py` only) |
| `SESSION_CACHE_BACKEND` | `memory` | `memory` or `redis` — same switch as the server-side `stls_core.SessionCacheFactory` |
| `SESSION_CACHE_REDIS_URL` | `redis://localhost:6379` | Only used when `SESSION_CACHE_BACKEND=redis` |
| `SESSION_CACHE_REDIS_NAMESPACE` | `stls:sc` | Redis key prefix, distinct from the keystore's `stls:ks:*` |
| `SESSION_CACHE_TTL` | `3600` | Key-session idle TTL, seconds (sliding window) |

> Key sessions (kid + key material) are cached via a pluggable backend — same env var names as the server-side
> `stls_core.SessionCacheFactory`, so there's one naming convention across the whole stls stack. `memory` (default)
> lives in process and does not survive restarts or multi-instance deployments; switch to `redis` on Cloud Run, which
> does not guarantee that consecutive requests for the same `session_id` land on the same instance. This applies to
> `base`/`arqit_py` too, not just `pqc`. (Not a direct import of `stls_core`'s cache — see the note at the top of
> `secure_transport.py` for why.)

### Identity presentation (issue #42 follow-up)

| Variable | Default | Description |
|---|---|---|
| `IDENTITY_AGENT_ID` | *(unset)* | Unset = this service presents no identity at all — every call behaves exactly as before this feature. Set to `sofia-client-secure` after bootstrapping (see below). |
| `GOVERNING_AUTHORITY_HOST` | `sofia.sparkle.example.com` | Must match `identity_manager/.env`'s own value. |
| `IDENTITY_KEYSTORE_BACKEND` / `_REDIS_URL` / `_REDIS_NAMESPACE` | `redis` / `redis://localhost:6379` / `stls:identity:signingkey` | Must point at the SAME Redis + namespace as `identity_manager/.env` — this service reads the signing key `bootstrap_sofia_client_secure_identity.py` wrote there, it doesn't generate its own. |
| `IDENTITY_CREDENTIAL_CACHE_BACKEND` | `redis` | Same reasoning — must be `redis` (not the `memory` default) to find the credential that bootstrap script cached. |
| `STATUS_LIST_REDIS_URL` | `redis://localhost:6379` | Fallback for the credential cache above when a dedicated `IDENTITY_CREDENTIAL_CACHE_REDIS_URL` isn't set. |

Lets this service present a signed `VerifiablePresentation` when an agent requires one instead of just a
PQC-encrypted session — e.g. the coordinator in `samples/server/sofia-admin`, once that service's own
`REQUIRE_IDENTITY_PRESENTATION=true`. `secure_transport.py` recognizes the resulting 401
(`ERR_IDENTITY_CHALLENGE_REQUIRED`) on `/secure/send`/`/secure/stream`, signs the server-issued challenge, and
retries the SAME call once with the presentation attached — transparent to the Express backend and the browser,
same "sign and retry" dance `stls_a2a`'s own `STLSHttpxTransport` already does for Google-ADK-based clients
(`identity_challenge_from_response()`, exported from `stls_a2a` specifically so this lower-level,
`SecureA2ATransportAdapter`-based service could reuse the exact same 401 recognition).

**One-time setup**, before setting `IDENTITY_AGENT_ID` above — from `samples/server/sofia-admin/server/identity_manager/`
(same real Postgres/Redis as that service's own `.env`):

```bash
python bootstrap_sofia_client_secure_identity.py
```

Idempotent — safe to re-run. Without this step, `IDENTITY_AGENT_ID` set but no key/credential found means this
service silently presents nothing (immediate 401 from whoever required identity, no error raised here — check that
service's own logs, not this one's).

### Post-quantum key exchange (`KEY_PROVIDER_NAME=pqc`)

Hybrid X25519 + ML-KEM-768 handshake, performed lazily on the first `/secure/send` or `/secure/stream` call for a
session. Requires `liboqs-python`, pulled in via the `stls_a2a[pqc]` extra in `python/requirements.txt`, and the
liboqs C library baked into the image at build time (`ARG LIBOQS_VERSION` in the `Dockerfile`, currently `0.14.0`).
The C library version and the `liboqs-python` wrapper version must stay compatible — a mismatch surfaces as
`AttributeError` at runtime, not at install time.

---

## Agent card — secureUrl

For the secure transport to be used, an agent's `/.well-known/agent.json` should expose a `secureUrl` field:

```json
{
  "name": "my-agent",
  "url": "http://agent-host:8001/rpc",
  "secureUrl": "http://agent-host:8001/secure"
}
```

If `secureUrl` is absent the proxy falls back to `url`.  
The `secureUrl` value is passed directly to `SecureA2ATransportAdapter(base_url=secureUrl)`.

---

## Database setup

Same schema as sofia-client.  Run the migration against your PostgreSQL instance:

```bash
psql -U <user> -d sofia -f server/migrations/001_init.sql
# or:
npm run db:migrate --db=postgresql://user:pass@localhost/sofia
```

Key tables:

| Table | Purpose |
|---|---|
| `sf_agents_config` | Agent registry (`agent_name`, `url`, `api_key`) |
| `sf_agents_access` | User ↔ agent access control + profile |
| `sf_users` | Login users (mode `user`) and app credentials (mode `app`) |
| `sf_app_tokens` | One-time tokens for app-mode browser login |
| `sf_sessions` | Express session store |

---

## Docker

### Build and run with docker-compose (recommended)

```bash
# Copy and edit environment
cp .env.example .env

docker compose up --build
# → app available at http://localhost:8080
```

The `app` container runs `docker-entrypoint.sh` which:
1. Starts the Python secure transport service (`python/secure_transport.py`)
2. Waits up to 30 s for `/health` to return OK
3. Starts the Express server

### stls_a2a in Docker

`stls_a2a`/`stls_core` are installed straight from PyPI at build time —
the `Dockerfile` just runs `pip install -r python/requirements.txt`
(see that file's `stls_a2a[pqc]>=...` floor). No bundled wheels, no
manual steps required.

### Arqit SKA-Platform key provider

`KEY_PROVIDER_NAME=arqit_py` uses the Arqit SKA-Platform native Python
SDK — no JVM, no JAR, nothing to uncomment in the Dockerfile. Just point
it at your device config in `docker-compose.yml`:

```yaml
ARQIT_PY_CLIENT_CONFIG: /path/to/client-config.json
ARQIT_PY_SERVER_CONFIG: /path/to/server-config.json
```

### Deploy to Cloud Run

Two services, mirroring the `sofia-client` / `sofia-client-a` split:

| Service | Path | `VITE_AUTH_MODE` | Notes |
|---|---|---|---|
| `sofia-client-secure` | domain root | `user` | Username/password login |
| `sofia-client-secure-a` | `/a` (behind the internal LB) | `app` | App-to-app auth |

> `sofia-client-secure-a` serves from `/a`, same as `sofia-client-a`: `VITE_BASE=/a/` (build-time, baked into the
> asset paths and API calls via `src/api/apiBase.ts`) paired with `BASE_PATH=/a` (runtime, read by
> `server/src/config.ts` and used to mount the Express routers/static files in `server/src/index.ts`).

```bash

# ── sofia-client-secure (root path, user auth) ─────────────────────────────
# test -da fare senza VPN
docker build --build-arg VITE_MODE=production --build-arg VITE_AUTH_MODE=user --build-arg LIBOQS_VERSION=0.14.0 \
  -t europe-west8-docker.pkg.dev/spk-dev-dt-prc-0/sofia/sofia-client-secure:latest .
# produzione
docker build --build-arg VITE_MODE=production --build-arg VITE_AUTH_MODE=user --build-arg LIBOQS_VERSION=0.14.0 \
  -t europe-west8-docker.pkg.dev/spk-pro-dt-prc-0/sofia/sofia-client-secure:latest .

# ── sofia-client-secure-a (served at /a behind the internal LB, app auth) ──
# test
docker build --build-arg VITE_MODE=production --build-arg VITE_AUTH_MODE=app --build-arg VITE_BASE=/a/ --build-arg LIBOQS_VERSION=0.14.0 \
  -t europe-west8-docker.pkg.dev/spk-dev-dt-prc-0/sofia/sofia-client-secure-a:latest .
# produzione
docker build --build-arg VITE_MODE=production --build-arg VITE_AUTH_MODE=app --build-arg VITE_BASE=/a/ --build-arg LIBOQS_VERSION=0.14.0 \
  -t europe-west8-docker.pkg.dev/spk-pro-dt-prc-0/sofia/sofia-client-secure-a:latest .

# servono solo per le push - con i comandi di sopra la build e' comunque effettuata su docker locale
gcloud auth login
gcloud auth configure-docker europe-west8-docker.pkg.dev

# dev
docker push europe-west8-docker.pkg.dev/spk-dev-dt-prc-0/sofia/sofia-client-secure:latest
docker push europe-west8-docker.pkg.dev/spk-dev-dt-prc-0/sofia/sofia-client-secure-a:latest
# produzione
docker push europe-west8-docker.pkg.dev/spk-pro-dt-prc-0/sofia/sofia-client-secure:latest
docker push europe-west8-docker.pkg.dev/spk-pro-dt-prc-0/sofia/sofia-client-secure-a:latest

# Deploy — sofia-client-secure (served at domain root, no BASE_PATH needed)
gcloud run deploy sofia-client-secure \
  --image europe-west8-docker.pkg.dev/<project>/sofia/sofia-client-secure:latest \
  --region europe-west8 \
  --platform managed \
  --allow-unauthenticated \
  --vpc-connector <redis-vpc-connector> \
  --set-env-vars "SESSION_SECRET=<secret>,DB_HOST=<host>,DB_NAME=<db>,DB_USER=<user>,DB_PASSWORD=<pw>,KEY_PROVIDER_NAME=<base|arqit_py|pqc>,SESSION_CACHE_BACKEND=redis,SESSION_CACHE_REDIS_URL=redis://<memorystore-ip>:6379"

# Deploy — sofia-client-secure-a (served at /a behind the internal LB)
gcloud run deploy sofia-client-secure-a \
  --image europe-west8-docker.pkg.dev/<project>/sofia/sofia-client-secure-a:latest \
  --region europe-west8 \
  --platform managed \
  --allow-unauthenticated \
  --vpc-connector <redis-vpc-connector> \
  --set-env-vars "SESSION_SECRET=<secret>,DB_HOST=<host>,DB_NAME=<db>,DB_USER=<user>,DB_PASSWORD=<pw>,KEY_PROVIDER_NAME=<base|arqit_py|pqc>,SESSION_CACHE_BACKEND=redis,SESSION_CACHE_REDIS_URL=redis://<memorystore-ip>:6379,BASE_PATH=/a"
```

> **Redis / Memorystore**: `SESSION_CACHE_BACKEND` defaults to `memory`, which does **not** survive Cloud Run's
> multi-instance/scale-to-zero behavior — set `SESSION_CACHE_BACKEND=redis` on both services for a real deployment,
> for every `KEY_PROVIDER_NAME` value (not just `pqc`). Cloud Run has no direct route to a private Memorystore
> instance, so both services also need a
> [Serverless VPC Access connector](https://cloud.google.com/run/docs/configuring/connecting-vpc) (`--vpc-connector`)
> reaching the Redis instance's VPC, with `SESSION_CACHE_REDIS_URL` pointed at its private IP. If you're running
> Redis as a public/reachable endpoint instead (e.g. local `docker-compose` testing), `--vpc-connector` is not
> needed.

> **`LIBOQS_VERSION`** is a build-time arg baked into the image (compiles liboqs from source — see the Dockerfile).
> Only relevant when `KEY_PROVIDER_NAME=pqc` will be used at runtime, but harmless to always build with it since the
> import is lazy. Bump it together with the `liboqs-python` version pinned in `python/requirements.txt`.

> **Cloud Run request timeout**: as with `sofia-client`/`sofia-client-a`, `--timeout` is intentionally not passed
> above — omitting it preserves whatever value the service already has, and only applies Cloud Run's own default the
> *first* time a service is created. Check the live value before deploying if in doubt:
> `gcloud run services describe <service> --region europe-west8 --format="value(spec.template.spec.timeoutSeconds)"`.

> **Note**: `VITE_MODE`, `VITE_AUTH_MODE`, `VITE_BASE`, and `LIBOQS_VERSION` are **build-time** arguments baked into
> the image. All other variables (`BASE_PATH`, `SESSION_SECRET`, `DB_*`, `KEY_PROVIDER_NAME`, `SESSION_CACHE_*`) are
> runtime env vars set on the Cloud Run service — never put them in the image.

---

## Auth modes

Identical to sofia-client:

| Mode | Description |
|---|---|
| `none` | No login. All agents in `sf_agents_config` are accessible to everyone. |
| `user` | Username + password login form. Access controlled via `sf_agents_access`. |
| `app` | App-to-app. External app authenticates with `POST /api/auth/app-login`, browser exchanges token via `GET /api/auth/exchange`. |
| `saml` | Real SSO against an external IdP via SAML v2 (`GET /api/auth/saml/login` → IdP → `POST /api/auth/saml/acs` → `GET /api/auth/saml/exchange`). See below. |

### Cross-site iframe embeds (`app` and `saml` modes)

When the app is loaded inside an `<iframe>` from a third-party portal, browsers refuse to persist/send the `sofia.sid` session cookie in that context. To keep working there, `GET /api/auth/exchange` (and its `saml` equivalent, `GET /api/auth/saml/exchange`) also returns `sessionToken` (the session id); the SPA keeps it in memory/`sessionStorage` and sends it back as `Authorization: Bearer <sessionToken>` on every subsequent `/api/*` call — including the key-session calls (`/api/proxy/connect`, `/disconnect`, `/heartbeat`) — instead of relying on the cookie (see `server/src/middleware/bearerAuth.ts` and `src/api/apiFetch.ts`). Same-site/standalone use is unaffected — it keeps working via the cookie exactly as before. Only `app`/`saml` modes are covered; `user` mode remains cookie-only.

For `saml` specifically, the IdP round trip (`/saml/login` → IdP → `/saml/acs`) is always a real top-level browser navigation — it has to leave the iframe to reach the IdP and come back, same as any SAML SP. A portal embedding this app must allow that (its `<iframe>` must not be sandboxed against top-level navigation); this app's code can't work around a portal that blocks it.

Who is allowed to embed the app is controlled by `FRAME_ANCESTORS` (see [Environment variables](#environment-variables)).

**Simulating an iframe embed locally** — add `--iframe` to the login simulation script:

```bash
node scripts/simulate-app-login.js ^
  --browser-url http://localhost:5173 ^
  --caller-user-id mario.rossi ^
  --iframe
```

It starts a tiny local server on `http://127.0.0.1:5555/` (change with `--harness-port`) serving a page that embeds the app in a centered `<iframe>`, and opens it. `127.0.0.1` and `localhost` are different "sites" for the browser, so the same cross-site cookie rules apply as with a real third-party domain. In DevTools check **Application → Cookies** (was `sofia.sid` accepted?) and **Network → `/api/agents`** (should be `200`, via cookie or via `Authorization: Bearer`). To test the `FRAME_ANCESTORS` restriction, start the server with `FRAME_ANCESTORS=http://127.0.0.1:5555` and confirm the iframe loads; change `--harness-port` without updating it and confirm the browser blocks the frame.

### SAML v2 SSO (`saml` mode)

`user_id`/`profile` come entirely from the IdP's signed assertion (NameID + every
asserted attribute, passed through verbatim) instead of a password or a
caller-declared value — see `server/src/saml.ts` and the `/saml/*` routes in
`server/src/routes/auth.ts`. Pre-provisioning is still required, same as
`user`/`app` mode: an admin creates one `sf_user` row (`type='saml'`) and the
matching `sf_agents_access` row(s) for each expected `NameID` *before* it can log
in (`server/migrations/006_add_saml.sql`) — an IdP-authenticated but unprovisioned
identity is rejected with a clear error at `/saml/acs`, not silently let through.

Required env vars (`SAML_IDP_ENTRY_POINT`, `SAML_IDP_CERT`, `SAML_SP_ENTITY_ID`,
`SAML_SP_CALLBACK_URL`; optional `SAML_IDP_ISSUER`) are documented in
`.env.example`. SP metadata for IdP-side configuration is served at
`GET /api/auth/saml/metadata`.

**Testing locally** — verified end-to-end against a real IdP. This repo doesn't
bundle a test IdP; run one in Docker, e.g.
[`kristophjunge/test-saml-idp`](https://github.com/kristophjunge/docker-test-saml-idp)
(SimpleSAMLphp), which ships two built-in test users (`user1`/`user1pass`,
`user2`/`user2pass`):
```bash
docker run -d --name=testidp -p 8443:8443 -p 8080:8080 \
  -e SIMPLESAMLPHP_SP_ENTITY_ID=http://localhost:3000/api/auth/saml/metadata \
  -e SIMPLESAMLPHP_SP_ASSERTION_CONSUMER_SERVICE=http://localhost:3000/api/auth/saml/acs \
  kristophjunge/test-saml-idp
```
Get its SSO URL and signing cert from its own metadata:
```bash
curl -s http://localhost:8080/simplesaml/saml2/idp/metadata.php > idp_metadata.xml
# SSO URL is the SingleSignOnService Location attribute
# Cert is the first ds:X509Certificate value (under <md:KeyDescriptor use="signing">)
```
Set `SAML_IDP_ENTRY_POINT` to that SSO URL and `SAML_IDP_CERT` to that cert
(the base64 body only — no `-----BEGIN/END CERTIFICATE-----` lines), plus
`SAML_SP_ENTITY_ID=http://localhost:3000/api/auth/saml/metadata` and
`SAML_SP_CALLBACK_URL=http://localhost:3000/api/auth/saml/acs` to match what
the container was started with above.

> **Gotcha found while testing this**: this particular image ignores the SP's
> requested `NameIDPolicy` (`identifierFormat: persistent` in `saml.ts`) and
> always returns a **transient** NameID — a random value, different on every
> login. A real IdP (Okta, Azure AD, Keycloak, …) normally honors that request
> or lets an admin pin a stable attribute as the NameID; this test image just
> doesn't. So you can't pre-provision `sf_user` with a value you pick in
> advance here: log in once, read the actual NameID `/saml/acs` logged (or
> rejected) at `[auth] saml/acs: unprovisioned NameID <value>`, then run
> `INSERT INTO sf_user (user_id, type, active) VALUES ('<that value>', 'saml', true);`
> plus a matching `sf_agents_access` row, and log in again.

Set `VITE_AUTH_MODE=saml`, `npm run dev:all`, and click "Sign in with SSO".

---

## Python service API

The service exposes seven endpoints, consumed by the Express proxy. All
of them except `/health` and the `/direct` pair key off a `session_id`
that the proxy creates via `/secure/connect` and keeps alive with
`/secure/heartbeat`.

### `GET /health`
Returns `{"ok": true, "active_sessions": <int>}` — the current number
of cached key sessions.

### `POST /secure/connect`
Initializes a new key session. Request: `{ "session_id": "<uuid>", "agent_name": "<optional>" }`.
Response: `{ "ok": true, "session_id": "...", "key_identifier": "..." }`.
Replaces any existing session with the same `session_id`.

### `POST /secure/disconnect`
Removes a key session immediately. Request: `{ "session_id": "<uuid>" }`.

### `POST /secure/heartbeat`
Refreshes a session's idle TTL. Request: `{ "session_id": "<uuid>" }` —
404 if the session is missing or already expired.

### `POST /secure/send`
Non-streaming call. **`session_id` is required** — a request without
it fails Pydantic validation before it ever reaches the agent.

```json
// Request
{ "session_id": "<uuid>", "url": "<secureUrl>", "payload": { "jsonrpc": "2.0", "method": "message/send", "params": {...}, "id": "1" } }

// Response — full jsonrpc envelope
{ "jsonrpc": "2.0", "id": "1", "result": { ... } }
```

### `POST /secure/stream`
True incremental streaming call — returns `text/event-stream`. Same
request shape as `/secure/send`. Internally relays each real SSE event
from `SecureA2ATransportAdapter.stream_secure_message()` as it arrives
(not a two-event simulation): `TaskArtifactUpdateEvent`s become
`{"jsonrpc":"2.0","id":...,"result":{"kind":"artifact-update",...}}`,
`TaskStatusUpdateEvent`s become
`{"jsonrpc":"2.0","id":...,"result":{"kind":"status-update","status":{"state":...},"final":...}}`,
and an upstream error becomes `{"error": {"message": ..., "code": ...}}`.

---

## Timeout reference

All timeout values are aligned to **180 s** to match the Python test baseline. The chain is:

```
Browser (useChatProd watchdog)
  → Express proxy (CONNECT + NO_DATA timers)
    → Python secure transport (stream_timeout)
      → Agent
```

### Client-side watchdog — `src/hooks/useChatProd.ts`
| Constant | Value | Purpose |
|---|---|---|
| `CLIENT_STREAM_TIMEOUT_MS` | 180 000 ms | Aborts if no SSE chunk is **yielded** within this window. Resets only on yielded chunks (status-update events that carry no parts do NOT reset it). |

### Express proxy — `server/src/routes/proxy.ts`
Applies to both `/stream` (production) and `/direct/stream` (debug) routes.

| Constant | Value | Purpose |
|---|---|---|
| `CONNECT_TIMEOUT_MS` | 180 000 ms | Max time to wait for the Python secure transport to open the SSE connection. |
| `NO_DATA_TIMEOUT_MS` | 180 000 ms | Max silence between consecutive SSE bytes from the Python service. |
| 180 s timer on `/send` | 180 000 ms | Max time for a non-streaming call to the Python secure transport. |
| `RPC_CARD_TIMEOUT_MS` / `RPC_CARD_ROUNDS` | 5 000 ms / 2 | Per-attempt agent card timeout when resolving the RPC URL; the second round (after 1 s) happens only on 5xx, 429, network error or timeout. |
| `CARD_TIMEOUT_MS` | 10 000 ms | Per-path timeout of `GET /api/proxy/card`, which answers 503 (UI keeps retrying) while the agent is not ready and 404 only when it has no card. |

### Python secure transport — `python/secure_transport.py`
| Parameter | Value | Purpose |
|---|---|---|
| `stream_timeout` | 180.0 s | Passed to `adapter.stream_secure_message()` — max time the adapter waits for the upstream agent to complete the secure streaming call. |
| `RETRY_DELAYS_S` / `RETRY_BUDGET_S` | 1, 2, 4, 8 s / 30 s | Agent retry, only on HTTP 503 or failure to connect, before the first stream chunk (PQC handshake included). Never on 502/504/500/4xx, timeouts or later errors. Abandoned if the caller disconnects. |
| `SESSION_CACHE_TTL` | 3600 s (env-configurable) | Key-session idle TTL, sliding window. Same name/default as the server-side `stls_core.SessionCacheFactory`. Enforced natively (Redis `EXPIRE`/`GETEX`, or an in-process check on the `memory` backend) — no separate cleanup sweep/interval. |

### Agent calls (frontend — debug mode) — `src/api/client.ts`
| Call | Value | Purpose |
|---|---|---|
| `sendChat` fetch | 180 000 ms | `AbortSignal.timeout` on the non-streaming direct fetch to the agent. |
| `streamChat` fetch | 180 000 ms | `AbortSignal.timeout` on the SSE fetch to the agent. |

This keeps the Sofia frontend's SSE parser (`parseLine`) happy without requiring native streaming support in the adapter.

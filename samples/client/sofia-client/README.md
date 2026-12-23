# Sofia Client

A React + TypeScript chat client for agents that implement the [A2A protocol](https://google.github.io/A2A/).

Runs in two modes selectable via environment variable:

| Mode | Description |
|------|-------------|
| **debug** | Direct agent connection by URL — no backend, no database. Ideal for local development and agent testing. |
| **production** | Full-stack mode: Express backend, PostgreSQL, access control, authentication, agent dropdown. Ready for Cloud Run. |

---

## Requirements

- Node.js ≥ 20
- npm ≥ 9
- PostgreSQL ≥ 14 *(production mode only)*

---

## Quick start — debug mode

```bash
# Install all dependencies (frontend + backend in one step)
npm install

# Start the Vite dev server on http://localhost:5174
npm run dev
```

In debug mode the app connects to any A2A agent by URL. No backend or database is required.

---

## Configuration

Copy `.env.example` to `.env` and edit as needed:

```bash
cp .env.example .env
```

### Key variables

| Variable | Values | Description |
|----------|--------|-------------|
| `VITE_MODE` | `debug` \| `production` | Selects the UI and backend behaviour. Embedded in the React bundle at build time. |
| `VITE_AUTH_MODE` | `none` \| `app` \| `user` \| `saml` | Authentication mode (production only). `saml` = real SSO against an external IdP — see "Authentication modes" below. |
| `VITE_BASE` | `/` \| `/a/` \| … | Base path when served under a sub-path (e.g. `/a/`). Must end with `/`. **Build-time** — pass as `--build-arg VITE_BASE=/a/` in Docker. Must match `BASE_PATH`. |
| `PORT` | `3001` | Express server port. Different from sofia-client-secure's `3000`, so both apps can run side by side in dev. |
| `BASE_PATH` | `` \| `/a` | Runtime base path prefix. Set to the same path as `VITE_BASE` (without trailing slash). Required when behind a path-based load balancer. |
| `SESSION_SECRET` | random string | Required when `VITE_AUTH_MODE` ≠ `none`. |
| `SESSION_TIMEOUT_MINUTES` | `30` | Inactivity session timeout. |
| `FRAME_ANCESTORS` | space-separated origins | Who may embed the app in an `<iframe>` (CSP `frame-ancestors`). Empty/unset (default) = no restriction, any site can embed the app. Set to restrict to known integrator origins, e.g. the domain of the portal embedding the app — see `server/src/middleware/securityHeaders.ts`. |
| `DB_HOST / DB_PORT / DB_NAME / DB_USER / DB_PASSWORD` | — | PostgreSQL connection (production only). |
| `SAML_IDP_ENTRY_POINT / SAML_IDP_CERT / SAML_SP_ENTITY_ID / SAML_SP_CALLBACK_URL` | — | Required when `VITE_AUTH_MODE=saml`. `SAML_IDP_ISSUER` optional. See `.env.example` and "Authentication modes" below. |

> `VITE_*` variables are **build-time** — they are compiled into the JavaScript bundle by Vite. Runtime variables (`BASE_PATH`, `DB_*`, `SESSION_SECRET`, `PORT`) are read by the Express server at startup.

> **Base path pairing**: `VITE_BASE` and `BASE_PATH` must always be set together.  
> `VITE_BASE=/a/` → assets served at `/a/assets/…` and API calls go to `/a/api/…`.  
> `BASE_PATH=/a` → Express mounts routes at `/a/api/…`.

---

## Production mode

### 1 — Database setup

```bash
psql -d <your_db> -f server/migrations/001_init.sql
```

Creates the following tables:

| Table | Purpose |
|-------|---------|
| `sf_user` | Users and apps that can authenticate |
| `sf_agents_config` | Agent name → URL + optional API key |
| `sf_agents_access` | Per-user agent access + profile |
| `sf_app_tokens` | One-time tokens for app-to-app auth |
| `sf_sessions` | Server-side sessions (managed by `connect-pg-simple`) |

Run `server/migrations/006_add_saml.sql` as well when using `VITE_AUTH_MODE=saml` —
it adds `sf_user.type='saml'` and the one-time `sf_saml_tokens` bridge table.

### 2 — Authentication modes

#### `VITE_AUTH_MODE=none`
No login. All agents in `sf_agents_config` are accessible.

> **Security**: in this mode anyone who can reach the URL can chat with every configured agent (the server adds their API keys) and call `/api/suggestions` (LLM cost). Use it only on an internal network or behind another authentication layer (e.g. IAP, VPN, reverse-proxy auth). The server logs a warning at startup when `NODE_ENV=production` and the mode is `none`.

#### `VITE_AUTH_MODE=user`
Standard login form. Users authenticate with `user_id` + password.  
Credentials are stored in `sf_user` (type `user`, `pwd_hash` = bcrypt hash).

#### `VITE_AUTH_MODE=app`
App-to-app authentication. Two identities are involved:

| Identity | Field | Purpose |
|----------|-------|---------|
| **App credential** | `app_name` + `user_id` + `password` | Authentication only — validated against `sf_user`, never exposed to agents |
| **Caller identity** | `caller_user_id` + `caller_profile` | The end-user of the calling app — displayed in the Sofia header and injected into every agent message as metadata |

**Flow:**

1. External app calls `POST /api/auth/app-login` (server-to-server):
   ```json
   {
     "app_name":       "crm",
     "user_id":        "crm-svc",
     "password":       "...",
     "caller_user_id": "mario.rossi",
     "caller_profile": { "role": "agent", "tenant": "acme" }
   }
   ```
   Returns `{ "token": "<one-time-token>" }`.

2. External app navigates the user's browser to:
   ```
   https://sofia.example.com/?app_token=<token>
   ```

3. Sofia exchanges the token for a session. The token is single-use and expires in 5 minutes.

**Cross-site iframe embeds** (e.g. the app loaded inside an `<iframe>` from a third-party portal): browsers refuse to persist/send the `sofia.sid` session cookie in that context. To keep working there, step 3's response also returns `sessionToken` (the session id); the SPA keeps it in memory/`sessionStorage` and sends it back as `Authorization: Bearer <sessionToken>` on every subsequent `/api/*` call instead of relying on the cookie (see `server/src/middleware/bearerAuth.ts` and `src/api/apiFetch.ts`). Same-site/standalone use is unaffected — it keeps working via the cookie exactly as before.

Who is allowed to embed the app in an iframe is controlled by `FRAME_ANCESTORS` (see [Key variables](#key-variables)).

**What agents receive in every message:**
```json
{
  "params": {
    "message": {
      "parts": [...],
      "metadata": {
        "user_id":  "mario.rossi",
        "app_name": "crm",
        "profile":  { "role": "agent", "tenant": "acme" }
      }
    }
  }
}
```

**Header bar** shows: `crm / mario.rossi`

##### Simulate the app login locally

```bash
# Minimal — local dev (Express :3001 for API, Vite :5174 for the browser)
node scripts/simulate-app-login.js ^
  --password       secret ^
  --caller-user-id mario.rossi ^
  --browser-url    http://localhost:5174

# Full options (Windows cmd)
node scripts/simulate-app-login.js ^
  --url            http://localhost:3001 ^
  --browser-url    http://localhost:5174 ^
  --app-name       crm ^
  --user-id        crm-svc ^
  --password       s3cr3t ^
  --caller-user-id mario.rossi ^
  --caller-profile "{\"role\":\"agent\",\"tenant\":\"acme\"}"

# Print URL without opening the browser (CI / headless servers)
node scripts/simulate-app-login.js ^
  --password secret --caller-user-id mario.rossi ^
  --browser-url http://localhost:5174 --no-open

# Password via env var (avoids it appearing in shell history)
set SOFIA_APP_PASSWORD=secret
node scripts/simulate-app-login.js --caller-user-id mario.rossi --browser-url http://localhost:5174

# Against the internal LB (path-based routing, e.g. /a)
# --url and --browser-url both point to the LB base path

set NODE_TLS_REJECT_UNAUTHORIZED=0

node scripts/simulate-app-login.js ^
  --url            https://sofia-chat-dev.di.telecomitalia.it/a ^
  --browser-url    https://sofia-chat-dev.di.telecomitalia.it/a ^
  --app-name       ai_portal ^
  --user-id        ai_portal ^
  --password       <password> ^
  --caller-user-id mario.rossi ^
  --caller-profile "{\"role\":\"agent\",\"tenant\":\"acme\"}"
```

##### Simulate a cross-site iframe embed locally (`--iframe`)

To reproduce/verify the third-party iframe scenario (a third-party portal embedding the app) without a real external domain, add `--iframe`:

```bash
node scripts/simulate-app-login.js ^
  --browser-url http://localhost:5174 ^
  --caller-user-id mario.rossi ^
  --iframe
```

Instead of opening the app directly, this starts a tiny local server on `http://127.0.0.1:5555/` (change the port with `--harness-port`) that serves a page embedding the app in a centered `<iframe>`, and opens that page. `127.0.0.1` and `localhost` are different "sites" as far as the browser is concerned, so the exact same cross-site cookie rules apply as with a real third-party domain — this reliably reproduces the cookie being blocked, and lets you verify the `Authorization: Bearer` fallback picks it up instead.

What to check in DevTools once it opens:
- **Application → Cookies**: whether `sofia.sid` was set/sent for the iframe's origin.
- **Network → `/api/agents`**: should be `200`; inspect the request headers to see whether it succeeded via the cookie or via `Authorization: Bearer <sessionToken>`.

To also test the `FRAME_ANCESTORS` restriction, start the server with `FRAME_ANCESTORS=http://127.0.0.1:5555` and confirm the iframe loads; change `--harness-port` without updating `FRAME_ANCESTORS` and confirm the browser now blocks it (CSP violation in the console).

The harness server keeps running until you stop it with `Ctrl+C` in that terminal. The token itself is still single-use and expires in 5 minutes, so re-run the command for a fresh attempt.

#### `VITE_AUTH_MODE=saml`

Real SSO against an external IdP via SAML v2. `user_id`/`profile` come entirely
from the IdP's signed assertion (NameID + every asserted attribute, passed
through verbatim) instead of a password or a caller-declared value — see
`server/src/saml.ts` and the `/saml/*` routes in `server/src/routes/auth.ts`.

**Pre-provisioning is required**, same as `user`/`app` mode: an admin creates one
`sf_user` row (`type='saml'`) and the matching `sf_agents_access` row(s) for each
expected `NameID` *before* it can log in (`server/migrations/006_add_saml.sql`).
An IdP-authenticated but unprovisioned identity is rejected with a clear error at
`/saml/acs`, not silently let through.

**Flow:**

1. Browser navigates (top-level, not a fetch) to `GET /api/auth/saml/login`, which
   302s to the IdP's SSO URL (`SAML_IDP_ENTRY_POINT`).
2. The IdP authenticates the human and `POST`s the signed assertion to
   `POST /api/auth/saml/acs`.
3. On success, Sofia mints a one-time bridge token and redirects the browser to
   `/?saml_token=<token>` — the SPA exchanges it via `GET /api/auth/saml/exchange`,
   the same "token in the URL" mechanism `app` mode's `app_token`/`/exchange`
   already uses (and that already covers the cross-site iframe case below).

Required env vars (`SAML_IDP_ENTRY_POINT`, `SAML_IDP_CERT`, `SAML_SP_ENTITY_ID`,
`SAML_SP_CALLBACK_URL`; optional `SAML_IDP_ISSUER`) are documented in
`.env.example`. SP metadata for IdP-side configuration is served at
`GET /api/auth/saml/metadata`.

**Cross-site iframe embeds**: the `app_token`/`/exchange` mechanism above already
solves this (see that section), and `/saml/exchange` reuses it exactly — same
`sessionToken`/`Authorization: Bearer` fallback. The IdP round trip itself
(`/saml/login` → IdP → `/saml/acs`) is always a real top-level navigation: it has
to leave any embedding `<iframe>` to reach the IdP and come back, same as any SAML
SP. A portal embedding this app must allow that (its `<iframe>` must not be
sandboxed against top-level navigation) — this app's code can't work around a
portal that blocks it.

**Testing locally** — verified end-to-end against a real IdP. This repo doesn't
bundle a test IdP; run one in Docker, e.g.
[`kristophjunge/test-saml-idp`](https://github.com/kristophjunge/docker-test-saml-idp)
(SimpleSAMLphp), which ships two built-in test users (`user1`/`user1pass`,
`user2`/`user2pass`):
```bash
docker run -d --name=testidp -p 8443:8443 -p 8080:8080 \
  -e SIMPLESAMLPHP_SP_ENTITY_ID=http://localhost:3001/api/auth/saml/metadata \
  -e SIMPLESAMLPHP_SP_ASSERTION_CONSUMER_SERVICE=http://localhost:3001/api/auth/saml/acs \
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
`SAML_SP_ENTITY_ID=http://localhost:3001/api/auth/saml/metadata` and
`SAML_SP_CALLBACK_URL=http://localhost:3001/api/auth/saml/acs` to match what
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

Set `VITE_AUTH_MODE=saml`, start the app, and click "Sign in with SSO".

### From the outside, simulating external applications

```bash
node scripts/simulate-app-login.js --url https://sofia-chat-dev.example.com/a --browser-url https://sofia-chat-dev.example.com/a --app-name ai_portal --user-id ai_portal --password <password> --caller-user-id mario.rossi --caller-profile "{\"role\":\"agent\",\"tenant\":\"acme\"}"
```

> **Why two URLs?**  
> In local dev Express (`:3001`) handles API calls but does **not** serve the SPA — that runs on Vite (`:5174`).  
> `--url` is the target for the server-to-server `POST /api/auth/app-login`; `--browser-url` is where the token URL is opened.  
> In production (container) both point to the same host.  
> When behind a **path-based LB** (e.g. `/a`), both `--url` and `--browser-url` must include the sub-path (`https://host/a`). The script appends `/api/auth/app-login` to `--url`, which the LB routes correctly to the container now that `BASE_PATH=/a` is set.

**Session expiry**: after `SESSION_TIMEOUT_MINUTES` of inactivity the session is invalidated.  
- `app` mode → overlay "Session Expired" with reload button.  
- `user` mode → login form is shown again.

### 3 — Managing users

The `sf_user` table holds credentials for both human users (`type = 'user'`) and app-to-app clients (`type = 'app'`).

#### Generate a password hash

`bcryptjs` is already installed. Run the helper script to hash a plaintext password:

```bash
node scripts/hash-password.js mysecretpassword
# → $2a$10$...  (copy this value into pwd_hash)
```

#### Insert a human user (`VITE_AUTH_MODE=user`)

```sql
INSERT INTO sf_user (user_id, type, pwd_hash, active)
VALUES (
  'alice',
  'user',
  '$2a$10$...',   -- output of hash-password.js
  true
);
```

#### Insert an app account (`VITE_AUTH_MODE=app`)

`app_name` identifies the application; `user_id` is the service-account credential used for authentication.

```sql
INSERT INTO sf_user (user_id, app_name, type, pwd_hash, active)
VALUES (
  'crm-svc',   -- service-account credential (used only for authentication)
  'crm',       -- application name (shown in header, passed to agents)
  'app',
  '$2a$10$...',
  true
);
```

Then run the migration to add the new columns to `sf_app_tokens`:
```bash
psql -d <your_db> -f server/migrations/002_add_caller_to_app_tokens.sql
```

The `active` column can be set to `false` to disable a user/app without deleting the row.

---

### 4 — Access control

`sf_agents_access` controls which users/apps can access which agents.

#### User mode — grant a user access to an agent
The `user_id` matches the login `user_id`. The `profile` is injected as metadata.

```sql
INSERT INTO sf_agents_access (agent_name, user_id, profile)
VALUES ('my-agent', 'alice', '{"role": "admin"}');
```

Metadata injected for user mode:
```json
{ "metadata": { "user_id": "alice", "profile": { "role": "admin" } } }
```

#### App mode — grant a caller user access to an agent
The `user_id` here is the **`caller_user_id`** supplied by the calling app at login time.  
The profile in `sf_agents_access` is ignored in app mode — the `caller_profile` supplied at login time is used instead.

```sql
INSERT INTO sf_agents_access (agent_name, user_id)
VALUES ('my-agent', 'mario.rossi');   -- caller_user_id, not the sf_user credential
```

Metadata injected for app mode:
```json
{ "metadata": { "user_id": "mario.rossi", "app_name": "crm", "profile": { "role": "agent" } } }
```

### 5 — Running locally in production mode

```bash
# Terminal 1 — Express backend (hot-reload)
npm run dev:server

# Terminal 2 — Vite frontend (proxies /api/* → Express on :3001)
npm run dev
```

#### Alternative: both in one command

`scripts/dev-all.sh` starts the Express backend and the React dev
server together, in one terminal:

```bash
npm run dev:all      # or: bash scripts/dev-all.sh
```

Ctrl+C stops both. If it was started in the background instead
(no terminal to Ctrl+C in), stop it with:

```bash
npm run stop:all     # or: bash scripts/stop-all.sh
```

Ports (3001/5174) are different from sofia-client-secure's (3000/5173)
on purpose, so both apps can run at the same time in dev.

---

## Scripts

| Command | Description |
|---------|-------------|
| `npm run dev` | Vite frontend dev server (port 5174) |
| `npm run dev:server` | Express backend with hot-reload (port 3001) |
| `npm run dev:all` | Both of the above together in one terminal (Ctrl+C stops both) |
| `npm run stop:all` | Stops `dev:all` when it was started in the background |
| `npm run build` | Build React frontend → `dist/` |
| `npm run server:build` | Compile Express TypeScript → `server/dist/` |
| `npm run build:all` | Both of the above (used in Docker) |
| `npm run start` | Start Express in production (`node server/dist/index.js`) |
| `npm run preview` | Preview the production build at port 4173 |

---

## Project structure

```
sofia-client/
├── src/                        # React frontend
│   ├── api/
│   │   ├── client.ts           # Debug A2A client (direct to agent)
│   │   ├── prodClient.ts       # Production A2A client (via Express proxy)
│   │   ├── clientUtils.ts      # Shared JSON-RPC / normalisation helpers
│   │   └── apiBase.ts          # Runtime base path prefix (from VITE_BASE)
│   ├── components/
│   │   ├── parts/              # TextPartView (markdown), FilePartView, DataPartView
│   │   ├── AgentCard.tsx       # Agent details panel
│   │   ├── AgentSelector.tsx   # Production agent dropdown
│   │   ├── LoginForm.tsx       # User auth login form
│   │   └── ...
│   ├── hooks/
│   │   ├── useAgent.ts         # Debug: connect by URL
│   │   ├── useChat.ts          # Debug: send/stream messages
│   │   ├── useChatProd.ts      # Production: send/stream via backend proxy
│   │   └── useAuth.ts          # Production: session management
│   ├── AppDebug.tsx            # Debug UI
│   ├── AppProd.tsx             # Production UI
│   └── App.tsx                 # Mode switcher (VITE_MODE)
│
├── server/                     # Express backend (production mode)
│   ├── src/
│   │   ├── config.ts           # Env vars + validation
│   │   ├── db.ts               # PostgreSQL pool (pg)
│   │   ├── middleware/
│   │   │   ├── session.ts      # express-session + connect-pg-simple
│   │   │   └── requireAuth.ts  # Auth guard + inactivity check
│   │   └── routes/
│   │       ├── auth.ts         # /api/auth/*
│   │       ├── agents.ts       # /api/agents
│   │       └── proxy.ts        # /api/proxy/* (metadata injection + SSE relay)
│   ├── migrations/
│   │   └── 001_init.sql        # DB schema
│   └── tsconfig.json
│
├── Dockerfile                  # Multi-stage build for Cloud Run
├── .dockerignore
├── .env.example
├── package.json                # Unified — frontend + backend deps
├── tsconfig.json               # Frontend TypeScript config
└── vite.config.ts              # Vite config + A2A dev proxy
```

---

## Docker / Cloud Run

### Build the image

```bash
docker build \
  --build-arg VITE_MODE=production \
  --build-arg VITE_AUTH_MODE=user \
  -t sofia-client .
```

### Run locally

```bash
docker run -p 8080:8080 \
  -e SESSION_SECRET=<random-string> \
  -e DB_HOST=<host> \
  -e DB_NAME=<dbname> \
  -e DB_USER=<user> \
  -e DB_PASSWORD=<password> \
  sofia-client
```

### Deploy to Cloud Run

```bash
# Build and push to Artifact Registry
docker build \
  --build-arg VITE_MODE=production \
  --build-arg VITE_AUTH_MODE=user \
  -t europe-docker.pkg.dev/<project>/<repo>/sofia-client:latest .

# sofia-client
# test
docker build --build-arg VITE_MODE=production --build-arg VITE_AUTH_MODE=user -t europe-west8-docker.pkg.dev/spk-dev-dt-prc-0/sofia/sofia-client:latest .
# produzione
docker build --build-arg VITE_MODE=production --build-arg VITE_AUTH_MODE=user -t europe-west8-docker.pkg.dev/spk-pro-dt-prc-0/sofia/sofia-client:latest .

# sofia-client-a  (served at /a behind the internal LB)
# test
docker build --build-arg VITE_MODE=production --build-arg VITE_AUTH_MODE=app --build-arg VITE_BASE=/a/ -t europe-west8-docker.pkg.dev/spk-dev-dt-prc-0/sofia/sofia-client-a:latest .
# produzione
docker build --build-arg VITE_MODE=production --build-arg VITE_AUTH_MODE=app --build-arg VITE_BASE=/a/ -t europe-west8-docker.pkg.dev/spk-pro-dt-prc-0/sofia/sofia-client-a:latest .


gcloud auth login 

gcloud auth configure-docker europe-west8-docker.pkg.dev


# dev
docker push europe-west8-docker.pkg.dev/spk-dev-dt-prc-0/sofia/sofia-client:latest
docker push europe-west8-docker.pkg.dev/spk-dev-dt-prc-0/sofia/sofia-client-a:latest
# produzione
docker push europe-west8-docker.pkg.dev/spk-pro-dt-prc-0/sofia/sofia-client:latest
docker push europe-west8-docker.pkg.dev/spk-pro-dt-prc-0/sofia/sofia-client-a:latest


# Deploy — sofia-client (served at domain root, no BASE_PATH needed)
gcloud run deploy sofia-client \
  --image europe-docker.pkg.dev/<project>/<repo>/sofia-client:latest \
  --region europe-west8 \
  --platform managed \
  --allow-unauthenticated \
  --set-env-vars "SESSION_SECRET=<secret>,DB_HOST=<host>,DB_NAME=<db>,DB_USER=<user>,DB_PASSWORD=<pw>"

# Deploy — sofia-client-a (served at /a behind the internal LB)
gcloud run deploy sofia-client-a \
  --image europe-west8-docker.pkg.dev/<project>/<repo>/sofia-client-a:latest \
  --region europe-west8 \
  --platform managed \
  --allow-unauthenticated \
  --set-env-vars "SESSION_SECRET=<secret>,DB_HOST=<host>,DB_NAME=<db>,DB_USER=<user>,DB_PASSWORD=<pw>,BASE_PATH=/a"
```

> **Cloud Run request timeout**: `--timeout` is intentionally **not** passed here — Cloud Run keeps whatever value
> the service already has when the flag is omitted (it only applies its own default the *first* time a service is
> created). Checked on 2026-07-02: `sofia-client` = 800 s, `sofia-client-a` = 300 s. Both were ruled out as the
> cause of the "stream stops after ~2 minutes" issue — the actual cutoff traced back to the *agent's* own server
> (see the SSE section below), not to either of these services. Don't add `--timeout` to the commands above
> without first checking the live value — passing a lower number than what's currently set would silently reduce
> it. To check: `gcloud run services describe <service> --region europe-west8 --format="value(spec.template.spec.timeoutSeconds)"`.

> **Note**: `VITE_MODE`, `VITE_AUTH_MODE` and `VITE_BASE` are **build-time** arguments baked into the image.  
> All other variables (`BASE_PATH`, `SESSION_SECRET`, `DB_*`) are runtime env vars set in Cloud Run — never put them in the image.  
> For `sofia-client-a`, always pass `BASE_PATH=/a` as a runtime env var to match the LB path prefix.

---

## Timeout reference

All timeouts in the application, grouped by layer.

### Session & authentication

| Timeout | Default | Where to change |
|---------|---------|-----------------|
| **Session inactivity** — server destroys the session after this period of inactivity | 30 min | `SESSION_TIMEOUT_MINUTES` env var (runtime) |
| **App one-time token expiry** — the token issued by `POST /api/auth/app-login` expires after this time | 5 min | Hardcoded in `server/src/routes/auth.ts` (`Date.now() + 5 * 60 * 1000`) |

### Agent connection (frontend — production mode)

These govern the startup overlay shown when selecting an agent that may be cold-starting.

| Timeout | Default | Where to change |
|---------|---------|-----------------|
| **Cold-start max wait** — total time the UI waits for the agent to respond before showing "Connection failed" | 60 s | `CONNECT_TIMEOUT_MS` constant at the top of `src/AppProd.tsx` |
| **Retry interval** — how often a new connection attempt is made while waiting | 5 s | `CONNECT_RETRY_MS` constant at the top of `src/AppProd.tsx` |

### Streaming (frontend — production mode)

| Timeout | Default | Where to change |
|---------|---------|-----------------|
| **SSE inactivity watchdog** — aborts the stream if no SSE chunk is yielded to the UI within this window; surfaces as "Request cancelled: agent did not respond in time". Resets only on chunks that carry visible parts or a final status, **not** on silent keep-alive status events. | 180 s | `CLIENT_STREAM_TIMEOUT_MS` constant at the top of `src/hooks/useChatProd.ts` |

### Agent calls (frontend — debug mode)

In debug mode the browser calls the agent directly (via the Vite dev proxy) without an Express backend. Both timeouts apply to the native `fetch` call.

| Timeout | Default | Where to change |
|---------|---------|-----------------|
| **Non-streaming request timeout** — max time for a `message/send` round-trip | 180 s | `AbortSignal.timeout(180_000)` in `sendChat` in `src/api/client.ts` |
| **SSE request timeout** — max total time for the entire `message/stream` SSE connection | 180 s | `AbortSignal.timeout(180_000)` in `streamChat` in `src/api/client.ts` |

### Backend proxy (server — production mode)

| Timeout | Default | Where to change |
|---------|---------|-----------------|
| **Non-streaming request timeout** — max time allowed for a `message/send` round-trip | 180 s | `AbortSignal.timeout(180_000)` in `server/src/routes/proxy.ts` (send handler) |
| **SSE first-byte timeout** — max time to receive the first byte from the agent on a streaming request; aborts with 502 if exceeded | 180 s | `CONNECT_TIMEOUT_MS` constant in `server/src/routes/proxy.ts` (stream handler) |
| **SSE no-data watchdog** — if the stream goes silent for this long after the first byte, the connection is aborted and an error event is written to the client | 180 s | `NO_DATA_TIMEOUT_MS` constant in `server/src/routes/proxy.ts` (stream handler) |
| **Agent card fetch timeout** — per-attempt timeout when resolving the RPC URL from `/.well-known/agent.json`; a second round is made after 1 s only on 5xx, 429, network error or timeout | 5 s, max 2 rounds | `RPC_CARD_TIMEOUT_MS` / `RPC_CARD_ROUNDS` in `server/src/routes/proxy.ts` |
| **Card endpoint timeout** (`GET /api/proxy/card`) — answers 503 (UI keeps retrying) while the agent is not ready, 404 only when it has no card | 10 s per path | `CARD_TIMEOUT_MS` in `server/src/routes/proxy.ts` |
| **Agent retry** (`/send`, `/stream`) — only on HTTP 503 or connection refused, before the first byte; never on 502/504/500/4xx or timeouts. Stops if the client disconnects | max 4 retries (1, 2, 4, 8 s), none scheduled beyond 30 s | `RETRY_DELAYS_MS` / `RETRY_BUDGET_MS` in `server/src/agentRetry.ts` |
| **RPC URL cache TTL** — how long the resolved agent RPC endpoint is cached before re-reading the agent card | 5 min | `RPC_CACHE_TTL_MS` constant at the top of `server/src/routes/proxy.ts` |

### Database pool (server)

| Timeout | Default | Where to change |
|---------|---------|-----------------|
| **Connection acquire timeout** — max time to obtain a connection from the pool | 5 s | `connectionTimeoutMillis` in `server/src/db.ts` |
| **Idle connection timeout** — how long an unused pooled connection is kept open before being closed | 30 s | `idleTimeoutMillis` in `server/src/db.ts` |

### UI

| Timeout | Default | Where to change |
|---------|---------|-----------------|
| **Error toast auto-dismiss** — how long the error banner stays visible before fading out | 6 s | `autoDismissMs` default prop in `src/components/ErrorToast.tsx` |

### Infrastructure (Dockerfile)

| Parameter | Value | Effect |
|-----------|-------|--------|
| `--interval` | 30 s | How often Cloud Run polls the health endpoint (`${BASE_PATH}/api/health`) |
| `--timeout` | 5 s | Max time a single health check probe may take |
| `--start-period` | 10 s | Grace period before the first health check fires |

### Infrastructure (Cloud Run service — outside this repo)

| Timeout | Live value (checked 2026-07-02) | Where to change |
|---------|----------------------------------|-----------------|
| **Request timeout** — Cloud Run kills the whole request (including an in-progress SSE stream) after this long, no matter what the app-level timeouts above say | `sofia-client` = 800 s, `sofia-client-a` = 300 s | `--timeout` flag on `gcloud run deploy` — not currently passed, so it's whatever was last configured (see note above the deploy commands) |

Both values comfortably exceed the 180 s app-level SSE watchdogs, so this was **ruled out** as the cause of streams stopping after ~2 minutes even though it was the first suspect — the actual cutoff was inside the *agent's own* server (it blocks synchronously on a non-streaming sub-agent call for longer than its own worker/process timeout allows, killing the SSE connection back to sofia-client), not a Cloud Run setting on either sofia-client service.
| `--failure-threshold` | 12 | Number of consecutive failures before the container is considered unhealthy — combined with the above, the container has up to **10 + 12 × 10 = 130 s** to become healthy |

Change these in the `HEALTHCHECK` directive in `Dockerfile`.

---

## UI features

- **Markdown + HTML rendering** — agent responses are rendered with full markdown support (headings, tables, code blocks, lists, blockquotes)
- **Resizable response bubbles** — drag the bottom-right handle to widen agent messages (useful for wide tables)
- **Agent chip in header** — when connected, shows agent name and version; click to toggle the detail panel
- **Streaming** — SSE streaming with live cursor indicator; toggle per session
- **Debug drawer** — per-message collapsible panel showing raw A2A request/response JSON
- **Tool calls** — `DataPart` items shown in a collapsible "tool calls" drawer

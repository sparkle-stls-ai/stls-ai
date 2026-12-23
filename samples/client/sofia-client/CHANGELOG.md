# Changelog

All notable changes to **sofia-client** are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
Versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.1.0] — 2026-12-23

Issue #87: real SAML v2 Service Provider support, as a new `VITE_AUTH_MODE=saml`
alongside the existing `none`/`app`/`user`. Ports the same change made to
`sofia-client-secure` 1.1.0 (identical `auth.ts`/`saml.ts`/session/middleware
code — this sample is its plain-A2A twin; see that release's own CHANGELOG entry
for the full design notes). Binding the verified identity further into the A2A
pipeline is out of scope here — tracked separately as #88.

### Added
- `server/src/saml.ts`: wraps `@node-saml/node-saml`, requesting a `persistent`
  NameID explicitly (required by the pre-provisioning model below).
- `server/src/routes/auth.ts`: `GET /saml/login`, `POST /saml/acs`,
  `GET /saml/exchange`, `GET /saml/metadata` — active only when `AUTH_MODE=saml`.
  Pre-provisioning required (an IdP-authenticated NameID with no matching
  `sf_user` row is rejected with a 403, not silently let through); rate-limited
  via the existing `rejectIfLimited`/`recordFailure`/`recordSuccess`, same as
  `/login` and `/app-login`.
- `server/migrations/006_add_saml.sql`: `sf_user.type` gains `'saml'`;
  `pwd_hash` made nullable; new `sf_saml_tokens` table.
- `server/src/routes/proxy.ts`: `resolveAgent()`'s `AUTH_MODE === 'app'` branch
  extended to `'app' || 'saml'`.
- `src/hooks/useAuth.ts` / `src/AppProd.tsx`: "Sign in with SSO" screen and
  `saml_token` exchange.
- `.env.example`, `README.md`: `SAML_*` config and a local test recipe against a
  real IdP (`kristophjunge/test-saml-idp`).

Verified against a real IdP (not mocked): full happy-path round trip, a
malformed-assertion rejection, and a validly-signed-but-unprovisioned-identity
rejection. Full regression pass confirmed `none`/`user`/`app` modes unaffected.

## [1.0.6] — 2026-12-07

Version bump only, to stay aligned with `sofia-client-secure` 1.0.6 —
no code change here. That release fixed a missing session-expiry
re-handshake in `secure_transport.py`'s `_send_with_identity_retry()`/
`_stream_with_identity_retry()`; this sample has no such file (it talks
to plain `/a2a` agents directly over `fetch`, no Python secure-transport
sidecar, no STLS session at all — see this twin's own `src/api/client.ts`),
so there's nothing here for that fix to apply to.

## [1.0.5] — 2026-12-05

Ports the same auth-hardening fixes made to `sofia-client-secure` 1.0.5
(identical `auth.ts`/session/middleware code — this sample is its
plain-A2A twin), on top of its own fix below.

### Added
- CSRF protection for the cookie-session auth path (`server/src/middleware/csrf.ts`):
  double-submit token, stored in the session and mirrored into a readable
  `sofia.csrf` cookie, echoed back by the frontend as `X-CSRF-Token`
  (`src/api/apiFetch.ts`) on every mutating call. Rejects with 403 when
  missing or mismatched.
  - Exempt when the request authenticates via `Authorization: Bearer`
    (`req.bearerAuthenticated`, set in `bearerAuth.ts`): that credential
    lives in `sessionStorage`, never attached ambiently by the browser, so
    no cross-site page can ride on it — this covers the cross-site iframe
    embed and server-to-server app2app callers that use the same
    mechanism. Verified live (same-site cookie login, Bearer-only
    cross-site flow, and the mixed case where a browser lets a
    third-party cookie through alongside the Bearer header) that none of
    the three regress.
- Rate limiting on `GET /api/auth/exchange` (`routes/auth.ts`): reuses the
  existing failed-attempt limiter (`middleware/loginRateLimit.ts`), keyed
  on the `app_token` itself (the credential being checked) plus the
  caller's IP — same per-key/per-IP caps already applied to `/login` and
  `/app-login`. Verified live: 50 invalid-token attempts from one IP get
  a 429 from the 42nd request on.

### Fixed
- Format-string injection in the streaming proxy's error log
  (`server/src/routes/proxy.ts`): `console.error` took the error message
  as a trailing `util.format` argument while the attacker-controlled
  `agentName` was baked into the format-string argument itself, so an
  `agentName` containing `%s`/`%d` could consume or corrupt the logged
  error message. Fixed by interpolating the message directly into the
  log string instead of passing it as a separate argument.
- TOCTOU race in `GET /api/auth/exchange`'s one-time token consumption:
  the read (`SELECT ... WHERE used = FALSE`) and the write
  (`UPDATE ... SET used = TRUE`) were two separate queries, so two
  concurrent requests racing the same valid token could both pass the
  check and both establish a session before either write landed. Fixed
  by claiming the token in a single `UPDATE ... WHERE used = FALSE
  RETURNING ...`, relying on Postgres's row lock to let only one
  concurrent request win. Verified live: 10 concurrent requests with the
  same token now produce exactly one 200 and nine 401s.

### Changed
- Removed product-specific third-party portal naming from code comments
  and `.env.example` (generalized to "an external customer portal").

### Security
- Bumped `ws` (via a new `overrides` entry, `8.22.0` → `8.23.1`, pulled in
  transitively by `@google/genai`) and `dompurify` (`3.4.17` → `3.5.1`,
  already within its declared `^3.4.1` range) to close Dependabot alerts.
- Removed the stale, unused `server/package-lock.json`: `server/package.json`
  has no `dependencies` of its own ("Dependencies are managed by the root
  package.json") and `server/node_modules` isn't installed standalone, so
  this committed lockfile was never read by any `npm install` — it just sat
  out of sync with the real (root) lockfile and kept tripping Dependabot
  alerts (`proxy-addr`, `brace-expansion`, `body-parser`) that the root
  lockfile had already resolved.

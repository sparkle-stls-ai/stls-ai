# Changelog

All notable changes to **sofia-client-secure** are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
Versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [1.0.6] — 2026-12-07

### Changed

- `python/requirements.txt`: `stls_identity` floor raised to `>=0.1.10`.
  `identity_challenge_handler_from_env()` (used by `secure_transport.py`
  to present this service's own identity to agents that require it, e.g.
  the coordinator) now resolves this service's CURRENT
  `verification_method_id` automatically after a key rotation instead of
  defaulting to the stale `"{holder_did}#key-1"` — see stls-identity's
  CHANGELOG, 0.1.10. This service's own `IDENTITY_PG_DSN`/
  `IDENTITY_PG_DID_TABLE` (`.env.example`) exist specifically to make
  that resolution possible; no code change needed here, only the floor.

### Fixed
- `python/secure_transport.py` (the sidecar every secure call to an agent,
  e.g. `samples/server/sofia-admin`'s coordinator, goes through) had no
  handling at all for `ERR_SESSION_EXPIRED` (-32004): a 401 shaped that way
  fell through `identity_challenge_from_response()` (which, by design,
  returns `None` for it — that error justifies a re-handshake, not an
  identity retry) straight into `raise`, surfacing as an unrecovered 502
  all the way to the browser. This is architecturally separate from
  `STLSHttpxTransport` (`stls_a2a`'s own transport, used by
  `ContextualSecureRemoteA2aAgent`/google-adk callers): this sidecar talks
  to `SecureA2ATransportAdapter` directly and had its own, independent,
  hand-rolled retry layer that only covered cold-start 503s and
  `ERR_IDENTITY_CHALLENGE_REQUIRED` — never session expiry, by the idle
  TTL or by `SESSION_KEY_MAX_AGE_SECONDS` (issue #6).
  `_send_with_identity_retry()`/`_stream_with_identity_retry()` now check
  for `ERR_SESSION_EXPIRED` first (same order as `STLSHttpxTransport`'s
  own `_handle_sync()`/`_open_stream()`) and re-handshake once via a new
  `_rehandshake_session()` — a fresh key from `KeySessionProviderFactory`
  for `base`/`arqit_py`, a fresh KEM for `pqc` — before retrying, with
  `identity_retried` reset to `False` across that re-handshake (the new
  session has never presented an identity, regardless of whether the old
  one already used its one identity retry — carrying the flag forward is
  exactly the bug just found and fixed in `stls_a2a`'s own
  `STLSHttpxTransport`; see that package's CHANGELOG, [0.1.20]).
  Needed the `stls_a2a` package's `looks_like_session_expired()` and
  `ERR_SESSION_EXPIRED`, newly exported from its root for this exact
  purpose (mirroring `identity_challenge_from_response()`, already public
  for the same reason) — requires `stls_a2a>=0.1.20`.

## [1.0.5] — 2026-12-05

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
    mechanism. Verified live against the existing
    `scripts/simulate-app-login.js` flow (direct cookie-session login,
    Bearer-only cross-site flow, and the mixed case where a browser lets
    a third-party cookie through alongside the Bearer header) that none
    of the three regress.
- Rate limiting on `GET /api/auth/exchange` (`routes/auth.ts`): reuses the
  existing failed-attempt limiter (`middleware/loginRateLimit.ts`), keyed
  on the `app_token` itself (the credential being checked) plus the
  caller's IP — same per-key/per-IP caps already applied to `/login` and
  `/app-login`. Verified live: 50 invalid-token attempts from one IP get
  a 429 from the 42nd request on.

### Fixed
- TOCTOU race in `GET /api/auth/exchange`'s one-time token consumption:
  the read (`SELECT ... WHERE used = FALSE`) and the write
  (`UPDATE ... SET used = TRUE`) were two separate queries, so two
  concurrent requests racing the same valid token could both pass the
  check and both establish a session before either write landed. Fixed
  by claiming the token in a single `UPDATE ... WHERE used = FALSE
  RETURNING ...`, relying on Postgres's row lock to let only one
  concurrent request win. Verified live: 10 concurrent requests with the
  same token now produce exactly one 200 and nine 401s (previously the
  window could let more than one through).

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

import { Router, Request, Response } from 'express';
import express from 'express';
import crypto from 'crypto';
import bcrypt from 'bcryptjs';
import { pool } from '../db';
import { config } from '../config';
import type { SfUser } from '../types';
import { rejectIfLimited, recordFailure, recordSuccess } from '../middleware/loginRateLimit';
import { getSaml, profileToAttributes } from '../saml';

const router = Router();

// New session id on every successful authentication (prevents session fixation).
function regenerateSession(req: Request): Promise<void> {
  return new Promise((resolve, reject) => req.session.regenerate(err => (err ? reject(err) : resolve())));
}

// Compared against when the user doesn't exist, so a missing user costs the
// same bcrypt time as a wrong password (no user enumeration via timing).
const DUMMY_HASH = bcrypt.hashSync('sofia-dummy-password', 10);

async function checkPassword(password: string, hash: string | undefined): Promise<boolean> {
  const ok = await bcrypt.compare(password, hash ?? DUMMY_HASH);
  return ok && hash !== undefined;
}

// ---------------------------------------------------------------------------
// POST /api/auth/app-login
// Called server-to-server by an external app.
//
// Body:
//   app_name        — identifies the app in sf_user (e.g. "crm")
//   user_id         — sf_user credential used for authentication only
//   password        — plaintext password
//   caller_user_id  — end-user of the calling app (displayed in header + agent metadata)
//   caller_profile  — that user's profile object (optional, passed to agents)
//
// Returns: { token }  — one-time token valid for 5 minutes
// ---------------------------------------------------------------------------
router.post('/app-login', async (req: Request, res: Response): Promise<void> => {
  if (config.AUTH_MODE !== 'app') {
    res.status(404).json({ error: 'Not available in this auth mode' });
    return;
  }

  const { app_name, user_id, password, caller_user_id, caller_profile } = req.body as {
    app_name?: string;
    user_id?: string;
    password?: string;
    caller_user_id?: string;
    caller_profile?: Record<string, unknown>;
  };

  if (!app_name || !user_id || !password || !caller_user_id) {
    res.status(400).json({ error: 'app_name, user_id, password and caller_user_id are required' });
    return;
  }

  if (rejectIfLimited(req, res, user_id)) return;

  try {
    const result = await pool.query<SfUser>(
      'SELECT pwd_hash FROM sf_user WHERE user_id = $1 AND app_name = $2 AND type = $3 AND active = TRUE',
      [user_id, app_name, 'app']
    );

    if (!(await checkPassword(password, result.rows[0]?.pwd_hash))) {
      recordFailure(req, user_id);
      res.status(401).json({ error: 'Invalid credentials' });
      return;
    }
    recordSuccess(req, user_id);

    // One-time token valid for 5 minutes
    const token = crypto.randomBytes(32).toString('hex');
    const expiresAt = new Date(Date.now() + 5 * 60 * 1000);

    await pool.query(
      `INSERT INTO sf_app_tokens (token, user_id, app_name, caller_user_id, profile, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [token, user_id, app_name, caller_user_id, caller_profile ? JSON.stringify(caller_profile) : null, expiresAt]
    );

    res.json({ token });
  } catch (err) {
    console.error('[auth] app-login error:', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// ---------------------------------------------------------------------------
// GET /api/auth/exchange?app_token=<token>
// Browser-side: exchanges a one-time app token for a session.
// Called by the SPA on initial load when ?app_token is in the URL.
//
// Returns `sessionToken` (the session id) alongside the usual Set-Cookie.
// Same-site contexts can just rely on the cookie as before; a cross-site
// iframe embed (where the browser refuses to persist that cookie) instead
// keeps `sessionToken` in memory/sessionStorage and sends it back as
// `Authorization: Bearer <sessionToken>` on every subsequent call — see
// server/src/middleware/bearerAuth.ts.
//
// codeql[js/missing-rate-limiting]: rate-limited via rejectIfLimited()
// below (middleware/loginRateLimit.ts), keyed on app_token + IP — CodeQL's
// query only recognizes known middleware-chain limiters, not this in-body
// call, so it re-flags this handler on every scan despite the real check.
// ---------------------------------------------------------------------------
router.get('/exchange', async (req: Request, res: Response): Promise<void> => {
  if (config.AUTH_MODE !== 'app') {
    res.status(404).json({ error: 'Not available in this auth mode' });
    return;
  }

  const { app_token } = req.query as { app_token?: string };
  if (!app_token) {
    res.status(400).json({ error: 'app_token required' });
    return;
  }

  // The token itself stands in for a user_id here — it's the credential
  // being checked, so the same per-key/per-IP failed-attempt limiter used
  // for login applies the same way (counts only misses, success clears it).
  if (rejectIfLimited(req, res, app_token)) return;

  try {
    // Atomically claim the token: the UPDATE's row lock means only one of
    // two concurrent requests racing the same token can win, closing the
    // TOCTOU window a separate SELECT-then-UPDATE would leave open between
    // the read and the write.
    const result = await pool.query(
      `UPDATE sf_app_tokens
       SET used = TRUE
       WHERE token = $1 AND used = FALSE AND expires_at > NOW()
       RETURNING user_id, app_name, caller_user_id, profile`,
      [app_token]
    );

    if (!result.rows.length) {
      recordFailure(req, app_token);
      res.status(401).json({ error: 'Invalid or expired token' });
      return;
    }
    recordSuccess(req, app_token);

    const { user_id, app_name, caller_user_id, profile } = result.rows[0] as {
      user_id: string;
      app_name: string | null;
      caller_user_id: string;
      profile: Record<string, unknown> | null;
    };

    await regenerateSession(req);

    // Build session:
    //   userId        = caller_user_id  (displayed in header, passed to agents)
    //   appAuthUserId = user_id         (sf_user credential — used only for access control)
    //   appName       = app_name
    //   profile       = caller_profile
    req.session.userId        = caller_user_id;
    req.session.appAuthUserId = user_id;
    req.session.userType      = 'app';
    req.session.appName       = app_name;
    req.session.profile       = profile;
    req.session.lastActivity  = Date.now();
    req.session.authMode      = 'app';

    res.json({ ok: true, userId: caller_user_id, appName: app_name, sessionToken: req.sessionID });
  } catch (err) {
    console.error('[auth] exchange error:', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// ---------------------------------------------------------------------------
// GET /api/auth/saml/login
// Browser-side: SP-initiated redirect (top-level navigation, not a fetch — an
// iframe-embedded deployment must leave the iframe for the IdP round trip, same
// as any SAML SP) to the IdP's SSO endpoint.
// ---------------------------------------------------------------------------
router.get('/saml/login', async (req: Request, res: Response): Promise<void> => {
  if (config.AUTH_MODE !== 'saml') {
    res.status(404).json({ error: 'Not available in this auth mode' });
    return;
  }
  try {
    const url = await getSaml().getAuthorizeUrlAsync('', {});
    res.redirect(url);
  } catch (err) {
    console.error('[auth] saml/login error:', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// ---------------------------------------------------------------------------
// POST /api/auth/saml/acs  (Assertion Consumer Service)
// The IdP POSTs the SAMLResponse here as a real browser top-level navigation —
// the one place in this flow where Set-Cookie would actually stick even for an
// iframe-embedded deployment. Rather than rely on that, this mints a one-time
// bridge token and redirects to the SPA, which exchanges it below — exactly the
// same "token in the URL, exchanged by the SPA's own JS" mechanism /exchange
// above already uses for app-to-app mode, chosen specifically because it already
// solves the cross-site iframe case (see middleware/bearerAuth.ts).
// ---------------------------------------------------------------------------
// codeql[js/missing-rate-limiting]: rate-limited via rejectIfLimited() below
// (middleware/loginRateLimit.ts) — once by IP alone before any work (the
// 'saml-acs' placeholder key, since the real identity isn't known until
// after the assertion is parsed), and again by NameID+IP once it is known,
// same as /login and /app-login above. CodeQL's query only recognizes
// known middleware-chain limiters, not this in-body call, so it re-flags
// this handler on every scan despite the real check (see /exchange above
// for the same note).
router.post('/saml/acs', express.urlencoded({ extended: false }), async (req: Request, res: Response): Promise<void> => {
  if (config.AUTH_MODE !== 'saml') {
    res.status(404).json({ error: 'Not available in this auth mode' });
    return;
  }

  // Unauthenticated endpoint that reaches the database once the assertion's
  // signature validates (an IdP-authenticated but unprovisioned NameID still
  // hits sf_user below) — throttle by IP before the expensive XML/signature
  // work even starts, same reasoning as /login's and /app-login's checks.
  if (rejectIfLimited(req, res, 'saml-acs')) return;

  try {
    const { profile, loggedOut } = await getSaml().validatePostResponseAsync(req.body as Record<string, string>);
    if (loggedOut || !profile?.nameID) {
      recordFailure(req, 'saml-acs');
      res.status(401).send('SAML authentication failed');
      return;
    }

    const userId = profile.nameID;

    // Pre-provisioning required, same as 'user'/'app' mode: an IdP-authenticated
    // NameID with no sf_user row is rejected here with a clear error rather than
    // silently let through to a confusing 403 later (sf_agents_access is FK'd to
    // sf_user, so an unprovisioned identity could never pass an agent's access
    // check anyway).
    const userRow = await pool.query<SfUser>(
      `SELECT user_id FROM sf_user WHERE user_id = $1 AND type = 'saml' AND active = TRUE`,
      [userId]
    );
    if (!userRow.rows.length) {
      recordFailure(req, userId);
      console.warn(`[auth] saml/acs: unprovisioned NameID ${userId}`);
      res.status(403).send('This identity has not been granted access to this application.');
      return;
    }
    recordSuccess(req, 'saml-acs');
    recordSuccess(req, userId);

    const attributes = profileToAttributes(profile);
    const token = crypto.randomBytes(32).toString('hex');
    const expiresAt = new Date(Date.now() + 60 * 1000); // one-time bridge, consumed immediately by the SPA

    await pool.query(
      `INSERT INTO sf_saml_tokens (token, user_id, profile, expires_at) VALUES ($1, $2, $3, $4)`,
      [token, userId, JSON.stringify(attributes), expiresAt]
    );

    res.redirect(`${config.BASE_PATH}/?saml_token=${encodeURIComponent(token)}`);
  } catch (err) {
    recordFailure(req, 'saml-acs');
    console.error('[auth] saml/acs error:', err);
    res.status(401).send('SAML authentication failed');
  }
});

// ---------------------------------------------------------------------------
// GET /api/auth/saml/exchange?saml_token=<token>
// Browser-side: exchanges the one-time bridge token minted by /saml/acs for a
// session. Mirrors GET /api/auth/exchange (app-to-app mode) above exactly,
// including the sessionToken bridge for cross-site iframe embeds.
// ---------------------------------------------------------------------------
router.get('/saml/exchange', async (req: Request, res: Response): Promise<void> => {
  if (config.AUTH_MODE !== 'saml') {
    res.status(404).json({ error: 'Not available in this auth mode' });
    return;
  }

  const { saml_token } = req.query as { saml_token?: string };
  if (!saml_token) {
    res.status(400).json({ error: 'saml_token required' });
    return;
  }

  if (rejectIfLimited(req, res, saml_token)) return;

  try {
    const result = await pool.query(
      `UPDATE sf_saml_tokens
       SET used = TRUE
       WHERE token = $1 AND used = FALSE AND expires_at > NOW()
       RETURNING user_id, profile`,
      [saml_token]
    );

    if (!result.rows.length) {
      recordFailure(req, saml_token);
      res.status(401).json({ error: 'Invalid or expired token' });
      return;
    }
    recordSuccess(req, saml_token);

    const { user_id, profile } = result.rows[0] as { user_id: string; profile: Record<string, unknown> | null };

    await regenerateSession(req);

    req.session.userId        = user_id;
    req.session.appAuthUserId = null;
    req.session.userType      = 'saml';
    req.session.appName       = null;
    req.session.profile       = profile;
    req.session.lastActivity  = Date.now();
    req.session.authMode      = 'saml';

    res.json({ ok: true, userId: user_id, sessionToken: req.sessionID });
  } catch (err) {
    console.error('[auth] saml/exchange error:', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// ---------------------------------------------------------------------------
// GET /api/auth/saml/metadata  (public — no auth required)
// SP metadata XML for IdP-side configuration.
// ---------------------------------------------------------------------------
router.get('/saml/metadata', (_req: Request, res: Response): void => {
  if (config.AUTH_MODE !== 'saml') {
    res.status(404).json({ error: 'Not available in this auth mode' });
    return;
  }
  res.type('application/xml').send(getSaml().generateServiceProviderMetadata(null, null));
});

// ---------------------------------------------------------------------------
// POST /api/auth/login
// User login: validates user credentials, creates session.
// ---------------------------------------------------------------------------
router.post('/login', async (req: Request, res: Response): Promise<void> => {
  if (config.AUTH_MODE !== 'user') {
    res.status(404).json({ error: 'Not available in this auth mode' });
    return;
  }

  const { user_id, password } = req.body as { user_id?: string; password?: string };

  if (!user_id || !password) {
    res.status(400).json({ error: 'user_id and password are required' });
    return;
  }

  if (rejectIfLimited(req, res, user_id)) return;

  try {
    const result = await pool.query<SfUser>(
      `SELECT pwd_hash FROM sf_user
       WHERE user_id = $1 AND type = 'user' AND active = TRUE`,
      [user_id]
    );

    if (!(await checkPassword(password, result.rows[0]?.pwd_hash))) {
      recordFailure(req, user_id);
      res.status(401).json({ error: 'Invalid credentials' });
      return;
    }
    recordSuccess(req, user_id);

    await regenerateSession(req);
    req.session.userId        = user_id;
    req.session.appAuthUserId = null;
    req.session.userType      = 'user';
    req.session.appName       = null;
    req.session.profile       = null;
    req.session.lastActivity  = Date.now();
    req.session.authMode      = 'user';

    res.json({ ok: true, userId: user_id });
  } catch (err) {
    console.error('[auth] login error:', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// ---------------------------------------------------------------------------
// POST /api/auth/logout
// ---------------------------------------------------------------------------
router.post('/logout', (req: Request, res: Response): void => {
  req.session.destroy(() => {
    res.clearCookie('sofia.sid');
    res.json({ ok: true });
  });
});

// ---------------------------------------------------------------------------
// GET /api/auth/me
// Returns current session info (used by frontend to check auth state).
// ---------------------------------------------------------------------------
router.get('/me', (req: Request, res: Response): void => {
  // AUTH_MODE=none: no identity — return authenticated without user info
  // (ignore any stale session left over from a previous auth mode)
  if (config.AUTH_MODE === 'none') {
    res.json({ authenticated: true, userId: null, appName: null, authMode: 'none', mode: config.MODE });
    return;
  }

  if (!req.session.userId) {
    res.status(401).json({ authenticated: false, authMode: config.AUTH_MODE });
    return;
  }

  const sess = req.session;
  const now = Date.now();
  if (sess.lastActivity && now - sess.lastActivity > config.SESSION_TIMEOUT_MS) {
    req.session.destroy(() => {/* ignore */});
    res.status(401).json({ error: 'Session expired', authMode: sess.authMode });
    return;
  }

  sess.lastActivity = now;
  res.json({
    authenticated: true,
    userId:   sess.userId,       // caller_user_id (app) | login user_id (user) | NameID (saml)
    appName:  sess.appName ?? null,
    userType: sess.userType,
    authMode: config.AUTH_MODE,
    mode:     config.MODE,
  });
});

// ---------------------------------------------------------------------------
// GET /api/auth/config  (public — no auth required)
// Returns app mode/auth config so the frontend can adapt its UI.
// ---------------------------------------------------------------------------
router.get('/config', (_req: Request, res: Response): void => {
  res.json({ mode: config.MODE, authMode: config.AUTH_MODE });
});

export default router;

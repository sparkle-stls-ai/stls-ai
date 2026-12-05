import { Request, Response, NextFunction } from 'express';
import crypto from 'crypto';
import { config } from '../config';

const CSRF_COOKIE = 'sofia.csrf';
const CSRF_HEADER = 'x-csrf-token';
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

function safeEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Double-submit CSRF protection for the cookie-session auth path.
 *
 * `sofia.sid` already has SameSite=Lax, which blocks the classic cross-site
 * POST/fetch CSRF vectors in compliant browsers — but that's an implicit,
 * browser-dependent defense. This adds an explicit check: the server mints a
 * random token, stores it in the session, and mirrors it into a readable
 * (non-HttpOnly) cookie; the frontend echoes it back as `X-CSRF-Token` on
 * every mutating call (see src/api/apiFetch.ts). A cross-site page can embed
 * neither that cookie's value nor the header, so it can't satisfy the check
 * even if it rides the ambient session cookie.
 *
 * Exempt when the request was authenticated via `Authorization: Bearer`
 * (req.bearerAuthenticated, set in bearerAuth.ts): that token lives in
 * sessionStorage, readable only by this app's own JS, never attached
 * ambiently by the browser — so no cross-site page can ride on it, with or
 * without a CSRF token. This also covers server-to-server app2app callers
 * that authenticate the same way instead of via a browser cookie.
 */
export function csrfProtection(req: Request, res: Response, next: NextFunction): void {
  if (!req.session.userId) {
    // No authenticated session yet (pre-login, or AUTH_MODE=none) — nothing to forge.
    next();
    return;
  }

  if (!SAFE_METHODS.has(req.method) && !req.bearerAuthenticated) {
    const header = req.headers[CSRF_HEADER];
    const token = req.session.csrfToken;
    if (typeof header !== 'string' || !token || !safeEqual(token, header)) {
      res.status(403).json({ error: 'Missing or invalid CSRF token' });
      return;
    }
  }

  // Mint the token once per session, and keep refreshing the readable cookie
  // so the frontend always has a current value to echo back next time.
  if (!req.session.csrfToken) {
    req.session.csrfToken = crypto.randomBytes(32).toString('hex');
  }
  res.cookie(CSRF_COOKIE, req.session.csrfToken, {
    httpOnly: false, // must be readable by the frontend to echo back as a header
    secure: config.NODE_ENV === 'production',
    sameSite: 'lax',
    maxAge: config.SESSION_TIMEOUT_MS,
  });

  next();
}

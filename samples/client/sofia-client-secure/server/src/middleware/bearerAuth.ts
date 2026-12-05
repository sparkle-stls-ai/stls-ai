import { Request, Response, NextFunction } from 'express';
import { sign } from 'cookie-signature';
import { config } from '../config';

/**
 * Bearer-token compatibility shim for the session cookie.
 *
 * Some environments (e.g. Sofia Chat embedded in a third-party iframe, such as
 * an external customer portal) run in a cross-site context where
 * browsers refuse to persist or send the `sofia.sid` session cookie, even with
 * `credentials: 'include'`. To keep working there, the SPA may instead send
 * the session id it got from `/api/auth/exchange` as `Authorization: Bearer
 * <sessionToken>`.
 *
 * This middleware runs *before* `express-session` and, when a Bearer token is
 * present and no `sofia.sid` cookie was already sent, synthesizes the exact
 * signed cookie value express-session would have produced for that session id
 * and injects it into `req.headers.cookie`. From that point on,
 * express-session loads/saves the session from the same Postgres store exactly
 * as it does for a normal cookie-based request — no other code (requireAuth,
 * routes, session typings) needs to know the difference.
 *
 * The `sofia.sid` cookie set on the response for cookie-capable clients (plain
 * tabs, same-site embeds, `AUTH_MODE=user`) is completely unaffected.
 */
export function bearerAuth(req: Request, _res: Response, next: NextFunction): void {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    next();
    return;
  }

  const sessionToken = header.slice('Bearer '.length).trim();
  if (!sessionToken) {
    next();
    return;
  }

  // A Bearer credential was supplied. It lives in sessionStorage, readable
  // only by this app's own JS (never ambient like a cookie), so no
  // cross-site page can obtain or forge it — mark the request CSRF-exempt
  // (middleware/csrf.ts) regardless of whether the real `sofia.sid` cookie
  // also happens to ride along on this particular request. Some browsers
  // allow third-party cookies inconsistently across requests in a cross-site
  // iframe embed, so the exemption must not depend on that per-request detail.
  req.bearerAuthenticated = true;

  const existingCookies = req.headers.cookie ?? '';
  if (/(?:^|;\s*)sofia\.sid=/.test(existingCookies)) {
    // A real cookie was already sent (e.g. same-site tab) — prefer it, don't override.
    next();
    return;
  }

  const signed = 's:' + sign(sessionToken, config.SESSION_SECRET);
  const synthesizedCookie = `sofia.sid=${encodeURIComponent(signed)}`;
  req.headers.cookie = existingCookies ? `${existingCookies}; ${synthesizedCookie}` : synthesizedCookie;

  next();
}

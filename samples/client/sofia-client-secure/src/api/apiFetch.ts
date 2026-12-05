import { getSessionToken } from './sessionToken';

// Reads a single cookie by name from document.cookie. Used for the CSRF
// double-submit token (`sofia.csrf`), which is deliberately non-HttpOnly so
// this can read it — see server/src/middleware/csrf.ts.
function readCookie(name: string): string | null {
  const match = document.cookie.match(new RegExp(`(?:^|; )${name}=([^;]*)`));
  return match ? decodeURIComponent(match[1]) : null;
}

// ---------------------------------------------------------------------------
// fetch() wrapper used for every call to this app's own /api/*.
//
// Always sends credentials:'include' (unchanged — same-site/standalone use
// keeps working exactly as before via the `sofia.sid` cookie). When a Bearer
// session token is available (set after /api/auth/exchange), it's added as
// an Authorization header too, so the call also works in contexts where the
// cookie didn't survive (cross-site iframe embeds). The backend accepts
// either — see server/src/middleware/bearerAuth.ts.
//
// Also echoes the `sofia.csrf` cookie back as `X-CSRF-Token` when present,
// for the double-submit CSRF check (server/src/middleware/csrf.ts). Harmless
// to send on every call (including Bearer-authenticated ones, which are
// exempt from the check server-side, and GETs, which it ignores).
// ---------------------------------------------------------------------------
export function apiFetch(input: string, init: RequestInit = {}): Promise<Response> {
  const token = getSessionToken();
  const headers = new Headers(init.headers);
  if (token) headers.set('Authorization', `Bearer ${token}`);

  const csrfToken = readCookie('sofia.csrf');
  if (csrfToken) headers.set('X-CSRF-Token', csrfToken);

  return fetch(input, { ...init, credentials: 'include', headers });
}

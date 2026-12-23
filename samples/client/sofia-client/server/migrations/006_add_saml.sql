-- SAML v2 SSO support (VITE_AUTH_MODE=saml).
--
-- sf_user: a SAML-authenticated identity still gets a provisioned row here (same
-- pre-provisioning requirement as 'user'/'app' mode — sf_agents_access.user_id is
-- FK'd to sf_user, so an admin must create this row + the matching sf_agents_access
-- row(s) before that NameID can use any agent). It never logs in with a password:
-- POST /api/auth/login already 404s unless VITE_AUTH_MODE=user, so pwd_hash is
-- irrelevant for type='saml' and made nullable to say so honestly.
ALTER TABLE sf_user DROP CONSTRAINT IF EXISTS sf_user_type_check;
ALTER TABLE sf_user ADD CONSTRAINT sf_user_type_check CHECK (type IN ('user', 'app', 'saml'));
ALTER TABLE sf_user ALTER COLUMN pwd_hash DROP NOT NULL;

-- One-time bridge token, same purpose as sf_app_tokens for the app-login flow:
-- carries the result of POST /api/auth/saml/acs (a same-origin top-level redirect
-- from the IdP, where Set-Cookie works) across to GET /api/auth/saml/exchange
-- (called by the SPA's own JS, which also still works inside a cross-site iframe
-- embed via the Authorization: Bearer fallback — see server/src/middleware/
-- bearerAuth.ts). Not FK'd to sf_user: it is pure short-lived transport, not an
-- authorization decision — that happens in routes/auth.ts's ACS handler (looks up
-- sf_user before minting a token) and again per-agent in routes/proxy.ts's
-- resolveAgent() via sf_agents_access.
CREATE TABLE IF NOT EXISTS sf_saml_tokens (
  token       TEXT PRIMARY KEY,
  user_id     TEXT NOT NULL,
  profile     JSONB,
  created_at  TIMESTAMPTZ DEFAULT NOW(),
  expires_at  TIMESTAMPTZ NOT NULL,
  used        BOOLEAN NOT NULL DEFAULT FALSE
);

-- Example: provision a SAML identity that's allowed to log in, and give it access
-- to one agent (profile comes from the IdP assertion at login time, not from here).
-- INSERT INTO sf_user (user_id, type, active) VALUES ('alice@example.com', 'saml', true);
-- INSERT INTO sf_agents_access (agent_name, user_id) VALUES ('translator', 'alice@example.com');

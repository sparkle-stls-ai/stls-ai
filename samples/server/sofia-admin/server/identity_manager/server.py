from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager

import uvicorn
from dotenv import load_dotenv
from fastapi import FastAPI

load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s-%(levelname)-8s-%(name)s-%(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S",
)
logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# STLS-A2A imports
# ---------------------------------------------------------------------------
from stls_a2a import (
    KeySessionProvider,
    KeySessionProviderFactory,
    PostgresLoader,
    create_secure_a2a_endpoint,
    start_task_store_cleanup,
    ApiKeyManager,
    ApiKeyManagerGroup,
    default_audit_hook,
)
from stls_identity import request_presentation_verifier_from_env

# ---------------------------------------------------------------------------
# Global configuration
# ---------------------------------------------------------------------------

PORT        = int(os.getenv("PORT", 8001))
BASE_URL    = os.getenv("BASE_URL", "").rstrip("/")
AUTH_PG_DSN = os.getenv("AUTH_PG_DSN", "")

# Issue #45: require a verified DID/VC presentation (not just an API key)
# to call this agent — the most sensitive sub-agent on the platform
# (bootstraps/issues/revokes identities, onboards trust anchors). Off by
# default: the operator flips it on once the coordinator's identity has
# been bootstrapped (bootstrap_coordinator_identity.py, or just asking
# sofia_identity_agent in chat) and is ready to test it.
REQUIRE_IDENTITY_PRESENTATION = os.getenv("REQUIRE_IDENTITY_PRESENTATION", "false").strip().lower() == "true"

# ---------------------------------------------------------------------------
# Audit hook — shared, standard logging.
# In production: replace default_audit_hook() with a hook that sends to a SIEM.
# ---------------------------------------------------------------------------

_audit = default_audit_hook()

# ---------------------------------------------------------------------------
# Loaders - define where API keys come from
# ---------------------------------------------------------------------------
# PostgresLoader: only if AUTH_PG_DSN is configured
_pg_loader = (
    PostgresLoader(dsn=AUTH_PG_DSN, min_pool_size=1, max_pool_size=3)
    if AUTH_PG_DSN else None
)

pg_manager     = (
    ApiKeyManager.from_loader(_pg_loader, audit_hook=_audit)
    if _pg_loader else None
)

# ---------------------------------------------------------------------------
# ApiKeyManagerGroup — handles start/stop/health/refresh of all managers
# with a single call. None managers are silently ignored.
# ---------------------------------------------------------------------------
managers = (
    ApiKeyManagerGroup()
    .add("postgres_manager", pg_manager)
)

# ---------------------------------------------------------------------------
# Identity verifier (issue #45)
# ---------------------------------------------------------------------------
#
# Used to be a bespoke _build_identity_verifier()/_populate_coordinator_key()
# pair (pre-dating request_presentation_verifier_from_env(), see that
# function's own docstring) that pre-populated the coordinator's
# verification key into a trusted_keys dict ONCE, in lifespan(), at
# process startup — and NEVER refreshed it again. Found in production
# during a key-rotation test: this agent kept ACCEPTING the
# coordinator's presentations signed with its OLD, now-rotated-out key,
# while keys_management/redis/grantor_agent (already on
# request_presentation_verifier_from_env(), which resolves the holder's
# key live from its DID Document on every single verification, never
# caching it) correctly rejected the same stale signature with a 401.
# Switched to the same shared helper for consistency — no more
# special-casing the coordinator's key, no more silent, indefinite
# trust in a key that's since been rotated out.
_identity_verifier = request_presentation_verifier_from_env()


# ---------------------------------------------------------------------------
# FastAPI app
# ---------------------------------------------------------------------------

def build_app() -> FastAPI:

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        """
        Starts all managers at the beginning, stops them at shutdown.
        ApiKeyManagerGroup handles start/stop in order with a single call.
        """
        logger.info(
            "Starting ApiKeyManagerGroup (%d managers: %s)…",
            len(managers),
            ", ".join(managers._managers),
        )

        async with managers:
            yield                   # ← app running

    app = FastAPI(title="Multi-Agent KM Server", lifespan=lifespan)
    start_task_store_cleanup(app=app)

    # ── Provider STLS ─────────────────────────────────────────────────────
    key_session_provider: KeySessionProvider = KeySessionProviderFactory().get_session_provider(
        session_type=KeySessionProvider.KeySessionProviderType.SERVER,
        port=8081,
    )

    from agent_identity import sofia_identity_agent

    create_secure_a2a_endpoint(
        app=app,
        agent=sofia_identity_agent,
        key_session_provider=key_session_provider,
        path="/agents/sofia-identity/secure-a2a",
        base_url=BASE_URL, # needed to build the agent card with the correct URL
        framework="google-adk",
        api_key_manager=pg_manager,
        identity_verifier=_identity_verifier,
        # Issue #80 point 4 would close the plain /agents/sofia-identity/
        # endpoint once a verifier is configured — left enabled for now
        # per explicit instruction, revisit later.
    )

    
    # ── Diagnostic endpoints ──────────────────────────────────────────────

    @app.get("/auth/health")
    async def auth_health():
        """
        Health check of the authentication system.
        Shows the status of every manager and of the Redis cache.

        HTTP 200 → all managers in "ok" status
        HTTP 503 → at least one manager "degraded" or "error"
        """
        from fastapi.responses import JSONResponse as _JR
        data = await managers.health()          # ← ApiKeyManagerGroup
        status_code = 200 if data.get("status") == "ok" else 503
        return _JR(content=data, status_code=status_code)

    @app.post("/auth/refresh")
    async def auth_refresh():
        """
        Forces an immediate reload of keys from all loaders.
        Useful after a key rotation without restarting the server.
        """
        refreshed = await managers.refresh_all()    # ← ApiKeyManagerGroup
        return {"refreshed": refreshed}

    return app


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    app = build_app()

    _pg_status = (
        f"postgresql ({AUTH_PG_DSN[:20]}…)" if AUTH_PG_DSN
        else "disabled (AUTH_PG_DSN not set)"
    )
    _redis_url = os.getenv("REDIS_URL", "redis://localhost:6379")
    _use_redis = os.getenv("AUTH_KM_USE_REDIS", "true").lower() not in ("false", "0", "no")

    print("\n" + "=" * 70)
    print("📡 Multi-Agent KM Server — Port", PORT)
    print("=" * 70)
    print(f"\n🔐 Auth backends:")
    print(f"   PostgresLoader→ /agents/sofia-identity/    ({_pg_status})")
    print(f"\n   Redis cache: {'enabled (' + _redis_url + ')' if _use_redis else 'disabled (AUTH_KM_USE_REDIS=false)'}")
    print(f"\n🪪 Identity presentation (issue #45): {'REQUIRED' if REQUIRE_IDENTITY_PRESENTATION else 'disabled (REQUIRE_IDENTITY_PRESENTATION=false)'}")
    print(f"\n🌐 Global endpoints:")
    print(f"   Cards:   http://localhost:{PORT}/.well-known/agent-card.json")
    print(f"   Health:  http://localhost:{PORT}/auth/health")
    print(f"   Refresh: http://localhost:{PORT}/auth/refresh  (POST)")
    print(f"\n🤖 Agents:")
    for name, path in [
        ("sofia-identity",    "/agents/sofia-identity/secure-a2a"),

    ]:
        print(f"   {name:<22} http://localhost:{PORT}{path}")
    print()

    uvicorn.run(app, host="0.0.0.0", port=PORT)

if __name__ == "__main__":
    main()
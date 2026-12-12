"""
stls_core_constants.py
----------------------
Constants shared across all STLS packages (stls-core, stls-a2a, stls-mcp).

No external dependencies — stdlib only.
Importable from any module with no circular import risk.
"""

# ---------------------------------------------------------------------------
# STLS protocol version
# ---------------------------------------------------------------------------

STLS_VERSION: str = "1.0"
"""STLS protocol version included in every encrypted envelope."""

STLS_VERSION_2_0: str = "2.0"
"""
Protocol version 2.0 (issues #99/#100/#106): a PQC handshake negotiated
at this version or above carries a long-term identity signature over
its transcript (see stls_core_handshake_identity.py). Anti-replay
(issue #100) tracks the envelope's existing IV instead of adding a
sequence-number field, so it needs no wire-format change and applies
the same way regardless of the negotiated version (see
stls_core_anti_replay.py). A session negotiated at "1.0" simply skips
the identity signature — so an old client/server on either side of a
rolling deploy keeps working unchanged.
"""

SUPPORTED_PROTOCOL_VERSIONS: tuple[str, ...] = (STLS_VERSION, STLS_VERSION_2_0)
"""
All protocol versions this build of stls-core can speak, highest-
capability last. PQCHandshakeRequest.supported_protocols defaults to
this; perform_pqc_handshake() negotiates the highest version BOTH
sides declare support for (fails closed — PQCHandshakeError — if there
is no overlap at all, which cannot happen between two builds of this
same list, only against a hypothetical future build that drops "1.0").
"""


# ---------------------------------------------------------------------------
# HTTP headers
# ---------------------------------------------------------------------------

# STLS session identifiers
HEADER_SESSION_ID: str = "X-STLS-Session-ID"
"""Header carrying the STLS session_id on every encrypted request."""

HEADER_KID: str = "X-STLS-Kid"
"""Header carrying the current session's key identifier (kid)."""

# Authentication
HEADER_API_KEY: str = "X-API-Key"
"""Standard header for API key authentication."""

HEADER_AUTHORIZATION: str = "Authorization"
"""Standard HTTP header for a Bearer token."""

# Context metadata (used by stls-a2a, declared here to be shared)
HEADER_USER_ID: str = "X-STLS-User-Id"
"""Optional header to propagate the user_id in the agent's context."""

HEADER_PROFILE: str = "X-STLS-Profile"
"""Optional header to propagate the user profile in the agent's context."""


# ---------------------------------------------------------------------------
# Encrypted envelope fields
# ---------------------------------------------------------------------------

ENVELOPE_VERSION: str = "version"
ENVELOPE_SESSION_ID: str = "session_id"
ENVELOPE_IV: str = "iv"
ENVELOPE_CIPHERTEXT: str = "ciphertext"
ENVELOPE_TAG: str = "tag"
ENVELOPE_MAC: str = "mac"
"""
Keys of the JSON envelope produced by StlsTransport.encrypt().

Structure:
{
    "version":    "1.0",
    "session_id": "<uuid>",
    "iv":         "<base64 96-bit>",
    "ciphertext": "<base64>",
    "tag":        "<base64 128-bit GCM tag>",
    "mac":        "<base64 SHA-256 HMAC>"
}
"""


# ---------------------------------------------------------------------------
# HKDF domain separators
# ---------------------------------------------------------------------------

HKDF_INFO_AES: bytes = b"stls-aes-256-gcm"
"""Info label for deriving the AES key via HKDF-Expand (direction-less / legacy mode)."""

HKDF_INFO_HMAC: bytes = b"stls-hmac-sha256"
"""Info label for deriving the HMAC key via HKDF-Expand (direction-less / legacy mode)."""

HKDF_INFO_AES_C2S: bytes = b"stls-aes-256-gcm-c2s"
"""Info label for the client->server AES key, used only when StlsTransport is given a direction."""

HKDF_INFO_AES_S2C: bytes = b"stls-aes-256-gcm-s2c"
"""Info label for the server->client AES key, used only when StlsTransport is given a direction."""

HKDF_INFO_HMAC_C2S: bytes = b"stls-hmac-sha256-c2s"
"""Info label for the client->server HMAC key, used only when StlsTransport is given a direction."""

HKDF_INFO_HMAC_S2C: bytes = b"stls-hmac-sha256-s2c"
"""Info label for the server->client HMAC key, used only when StlsTransport is given a direction."""

HKDF_INFO_PROOF: bytes = b"stls-proof-sha256"
"""Info label for deriving the dedicated handshake proof key via HKDF-Expand (see issue #36) — never the raw session_key directly, and never shared with the AES/HMAC transport keys. Shared by the standard and PQC handshake flows."""


# ---------------------------------------------------------------------------
# Environment variables
# ---------------------------------------------------------------------------

ENV_KEY_PROVIDER_NAME: str = "KEY_PROVIDER_NAME"
"""
Name of the active key provider.
Supported values: "base" | "arqit_py" | "pqc"
Default: "base"
"""

ENV_KEY_SESSION_PORT: str = "KEY_SESSION_PORT"
"""Port used by the provider for the key session server."""

ENV_ARQIT_PY_CLIENT_CONFIG: str = "ARQIT_PY_CLIENT_CONFIG"
"""Path to the Arqit client (initiator) JSON configuration file."""

ENV_ARQIT_PY_SERVER_CONFIG: str = "ARQIT_PY_SERVER_CONFIG"
"""Path to the Arqit server (receiver) JSON configuration file."""

ENV_ARQIT_PY_TRANSPORT: str = "ARQIT_PY_TRANSPORT"
"""Arqit transport: "socket" (default) | "mqtt"."""

# Auth
ENV_AUTH_LOADER_BACKEND: str = "AUTH_LOADER_BACKEND"
"""API key loader backend: "static" | "file" | "postgres". Default: "static"."""

ENV_AUTH_KEYS_FILE: str = "AUTH_KEYS_FILE"
"""Path to the YAML/JSON API keys file (used by FileLoader)."""

ENV_AUTH_PG_DSN: str = "AUTH_PG_DSN"
"""asyncpg DSN for PostgresLoader (e.g. postgresql://user:pw@host/db)."""

ENV_AUTH_KEY_TTL: str = "AUTH_KEY_TTL"
"""TTL in seconds for KeyRecords in Redis. Default: 3600."""

ENV_AUTH_REFRESH_INTERVAL: str = "AUTH_REFRESH_INTERVAL"
"""Interval in seconds for the BackgroundRefresher. Default: 300."""

# Handshake long-term identity (issue #99)
ENV_HANDSHAKE_IDENTITY_REQUIRED: str = "STLS_HANDSHAKE_IDENTITY_REQUIRED"
"""
If "true", a PQC handshake that lacks a valid long-term identity
signature (or negotiates below protocol 2.0) is REJECTED outright —
fail-closed, no silent fallback to the unauthenticated 1.0 scheme.
Default: "false" (signature added when a signer/verifier is
configured, but not yet mandatory) — meant to be flipped to "true"
only once every client and server in a deployment has been upgraded,
so the rollout itself never breaks a mixed-version fleet.
"""

ENV_HANDSHAKE_SIGNING_KEY_ED25519: str = "STLS_HANDSHAKE_IDENTITY_SIGNING_KEY_ED25519"
"""Server-side: base64-encoded Ed25519 private key (32 raw bytes) used to sign the PQC handshake transcript. Unset = Ed25519 signing disabled. Same inline-base64 convention as STLS_CORE_ATREST_KEY."""

ENV_HANDSHAKE_SIGNING_KEY_MLDSA: str = "STLS_HANDSHAKE_IDENTITY_SIGNING_KEY_MLDSA"
"""Server-side: base64-encoded ML-DSA-65 private key used to sign the PQC handshake transcript. Unset = ML-DSA signing disabled."""

ENV_HANDSHAKE_TRUSTED_KEY_ED25519: str = "STLS_HANDSHAKE_IDENTITY_TRUSTED_KEY_ED25519"
"""Client-side: base64-encoded Ed25519 public key (32 raw bytes), pinned and verified against every handshake response."""

ENV_HANDSHAKE_TRUSTED_KEY_MLDSA: str = "STLS_HANDSHAKE_IDENTITY_TRUSTED_KEY_MLDSA"
"""Client-side: base64-encoded ML-DSA-65 public key, pinned and verified against every handshake response."""

# Anti-replay (issue #100)
#
# Design note: rather than a new sequence-number field (which would need
# wire-format changes and cross-replica-coordinated counters — two
# independent server replicas reconstituting the same StlsTransport from
# shared derived keys, issue #20, could otherwise race to assign the same
# seq to two distinct legitimate messages), this tracks the IV each
# encrypt() call already generates (96 random bits, already required to
# be fresh per message for AES-GCM's own security). No envelope field
# changes, no StlsTransport changes, works unmodified against every
# protocol version. See stls_core_anti_replay.py.
ENV_ANTI_REPLAY_BACKEND: str = "STLS_ANTI_REPLAY_BACKEND"
"""Anti-replay window backend: "memory" (default) | "redis" — same selection pattern as SESSION_CACHE_BACKEND / PENDING_CHALLENGE_CACHE_BACKEND."""

ENV_ANTI_REPLAY_WINDOW_SECONDS: str = "STLS_ANTI_REPLAY_WINDOW_SECONDS"
"""How long a seen IV is remembered and rejected if replayed again, in seconds. Default: 300 (5 minutes) — comfortably covers realistic request/retry latency without growing the tracked set unbounded."""


# ---------------------------------------------------------------------------
# STLS handshake endpoints
# ---------------------------------------------------------------------------

HANDSHAKE_PATH: str = "/stls/handshake"
"""Path of the STLS handshake endpoint, identical on stls-a2a and stls-mcp."""

HANDSHAKE_PQC_PATH: str = "/stls/pqc/handshake"
"""
Path of the PQC handshake endpoint (X25519 + ML-KEM-768).
Active when KEY_PROVIDER_NAME=pqc on stls-a2a and stls-mcp.
Extended wire format: includes the client's pubkey (PQCHandshakeRequest)
and the server's pubkey + ML-KEM ciphertext (PQCHandshakeResponse).
"""

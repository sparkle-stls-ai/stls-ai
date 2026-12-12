"""
server_mcp.py — 21_server_protocol_hardening
-----------------------------------------------
Same hardening (issues #99/#106/#100) as server.py, but over MCP
instead of A2A, and used for the CROSS-LANGUAGE demonstration: this
Python server is meant to be driven by the NODE client
(../../client/21_client_protocol_hardening/client_mcp.ts), proving the
handshake identity signature, version negotiation and anti-replay
window all behave identically regardless of which language wrote which
side. See server_mcp.ts (this same directory) for the Node server,
driven by this sample's Python client (client_mcp.py) — the two
directions together are the cross-language proof.

Shares server_keys.json with server.py (same bootstrap_keys.py, same
file) — run that script once, it covers both this and server.py.

Run:
    python server_mcp.py
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings

from stls_core import AntiReplayWindowFactory, KeySessionProviderFactory
from stls_core.providers.stls_core_providers_base import KeySessionProvider
from stls_mcp import create_secure_mcp_app

HERE = Path(__file__).parent
PORT = int(os.getenv("MCP_PORT", "8022"))
IDENTITY_ENABLED = os.getenv("IDENTITY_ENABLED", "true").strip().lower() != "false"

os.environ.setdefault("KEY_PROVIDER_NAME", "pqc")


def _load_server_identity_keys() -> None:
    if not IDENTITY_ENABLED:
        logger.info("IDENTITY_ENABLED=false — handshake responses will NOT be signed (issue #99 disabled).")
        return

    keys_file = HERE / "server_keys.json"
    if not keys_file.exists():
        raise SystemExit(f"{keys_file} not found — run `python bootstrap_keys.py` first.")
    keys = json.loads(keys_file.read_text())
    for env_name, value in keys.items():
        os.environ[env_name] = value
    logger.info("Handshake identity signing ENABLED (issue #99): hybrid Ed25519 + ML-DSA-65.")


_load_server_identity_keys()

mcp = FastMCP(
    "protocol-hardening-mcp",
    instructions="MCP server for the cross-language protocol hardening demo (issues #99/#106/#100).",
    stateless_http=True,
    json_response=True,
    streamable_http_path="/mcp",
    transport_security=TransportSecuritySettings(allowed_hosts=["127.0.0.1", "127.0.0.1:*", "localhost", "localhost:*"]),
)


@mcp.tool()
def echo(message: str) -> str:
    """Returns the message prefixed with the language of the server that answered."""
    return f"echo from python: {message!r}"


provider = KeySessionProviderFactory().get_session_provider(
    session_type=KeySessionProvider.KeySessionProviderType.SERVER, port=PORT, name="pqc",
)

app = create_secure_mcp_app(
    mcp,
    provider,
    # issue #100 — in-memory by default; STLS_ANTI_REPLAY_BACKEND=redis
    # for a window shared across replicas.
    anti_replay=AntiReplayWindowFactory.build(),
)

if __name__ == "__main__":
    import uvicorn

    print("\n" + "=" * 70)
    print(f"Protocol Hardening MCP sample, Python server — port {PORT}")
    print(f"handshake identity (issue #99): {'ENABLED' if IDENTITY_ENABLED else 'disabled'}")
    print("anti-replay window (issue #100): ENABLED (unconditional in this sample)")
    print("=" * 70)
    print(f"Plain:  http://localhost:{PORT}/mcp")
    print(f"Secure: http://localhost:{PORT}/mcp-stls\n")

    uvicorn.run(app, host="0.0.0.0", port=PORT)

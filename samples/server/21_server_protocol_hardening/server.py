"""
server.py — 21_server_protocol_hardening
-------------------------------------------
Echo agent over /secure-a2a (PQC provider) with issues #99/#106/#100
wired in. Paired with samples/client/21_client_protocol_hardening —
run `python bootstrap_keys.py` here first, it also writes the client's
half of the keys into that directory.

  - Long-term handshake identity (issue #99): reads server_keys.json
    (written by bootstrap_keys.py) and sets the two
    STLS_HANDSHAKE_IDENTITY_SIGNING_KEY_* env vars before the PQC
    handshake route is registered — perform_pqc_handshake() picks them
    up internally, no parameter needed here. Every handshake response
    is now signed (hybrid Ed25519 + ML-DSA-65) over the full transcript,
    including the KEM output fields (see
    stls_core_handshake_identity.py's own docstring for why that
    matters against a two-sided MITM).
  - Version negotiation (issue #106): automatic once the client sends
    PQCHandshakeRequest.supported_protocols — negotiates "2.0" with any
    client that offers it, "1.0" with one that doesn't (this sample's
    client always offers both; see client.py's scenario 3 for what an
    old client would get).
  - Anti-replay window (issue #100): anti_replay=AntiReplayWindowFactory.build()
    passed to create_secure_a2a_endpoint() — rejects any encrypted
    message whose IV has already been seen for its session, in-memory
    by default (STLS_ANTI_REPLAY_BACKEND=redis for multi-replica).

Distinct from, and NOT to be confused with, issue #15/#46's
`identity_verifier=` (see samples/server/19_identity_presentation) —
that's a DID/Verifiable-Credential check on WHO is calling (the client's
identity). This sample is about WHICH SERVER the client's handshake
actually reached (the server's identity) — same word, two unrelated
mechanisms protecting different things. This sample does not use
identity_verifier at all.

IDENTITY_ENABLED=false (env var, default true) disables #99 signing
only — #100's anti-replay stays on regardless, to demonstrate the two
are independent opt-ins. Run both ways (see README.md).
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

import uvicorn
from fastapi import FastAPI

from stls_a2a import AgentResponse, KeySessionProvider, KeySessionProviderFactory, create_secure_a2a_endpoint, start_task_store_cleanup
from stls_core import AntiReplayWindowFactory

HERE = Path(__file__).parent
PORT = int(os.getenv("PORT", "8021"))
IDENTITY_ENABLED = os.getenv("IDENTITY_ENABLED", "true").strip().lower() != "false"

# This sample is specifically about the PQC handshake path.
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


async def _echo_handler(request):
    message = (request.params or {}).get("message", {})
    parts = message.get("parts", [])
    text = next((p.get("text") for p in parts if isinstance(p, dict) and p.get("text")), "(no text)")
    result = {"parts": [{"type": "text", "text": f"echo: {text!r}"}]}
    return AgentResponse(result=result, id=request.id)


def start_server() -> None:
    _load_server_identity_keys()

    key_session_provider: KeySessionProvider = KeySessionProviderFactory().get_session_provider(
        session_type=KeySessionProvider.KeySessionProviderType.SERVER, port=PORT, name="pqc",
    )

    app = FastAPI(title="Protocol Hardening sample — Echo agent")
    start_task_store_cleanup(app=app)

    path = "/secure-a2a"
    create_secure_a2a_endpoint(
        app=app,
        agent=_echo_handler,
        key_session_provider=key_session_provider,
        path=path,
        base_url=f"http://localhost:{PORT}",
        framework="custom",
        enable_plain_endpoint=False,
        # issue #100 — in-memory by default; STLS_ANTI_REPLAY_BACKEND=redis
        # for a window shared across replicas.
        anti_replay=AntiReplayWindowFactory.build(),
    )

    print("\n" + "=" * 70)
    print(f"Protocol Hardening sample (issues #99/#106/#100) — port {PORT}")
    print(f"handshake identity (issue #99): {'ENABLED' if IDENTITY_ENABLED else 'disabled'}")
    print("anti-replay window (issue #100): ENABLED (unconditional in this sample)")
    print("=" * 70)
    print(f"Secure A2A: http://localhost:{PORT}{path}\n")

    uvicorn.run(app, host="0.0.0.0", port=PORT)


if __name__ == "__main__":
    start_server()

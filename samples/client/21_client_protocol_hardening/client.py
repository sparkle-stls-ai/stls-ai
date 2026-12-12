"""
client.py — 21_client_protocol_hardening
-------------------------------------------
Three scenarios against samples/server/21_server_protocol_hardening's
server.py, run in sequence:

  1. Correct trusted key configured (issue #99) -> handshake succeeds,
     identity_signatures present and verified, normal message works.
  2. The EXACT same encrypted envelope sent twice (captured-and-
     replayed, as an attacker on the wire would) -> second delivery
     rejected (issue #100).
  3. WRONG trusted key configured (simulates either a misconfigured
     pin or an active MITM presenting its own, differently-signed
     handshake) -> handshake rejected outright, not silently accepted.

Run, from the paired server directory, `python bootstrap_keys.py`
(writes client_keys.json here too) then start server.py — see this
sample's own README.md and the server's.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

HERE = Path(__file__).parent
BASE_URL = os.getenv("SERVER_URL", "http://localhost:8021")

os.environ.setdefault("KEY_PROVIDER_NAME", "pqc")

from stls_a2a.stls_a2a_integration import create_pqc_a2a_transport
from stls_a2a.stls_a2a_transport import A2AMessage
from stls_core.stls_core_handshake_identity import ed25519_generate_keypair


def _set_client_trusted_keys(keys: dict[str, str]) -> None:
    for name in (
        "STLS_HANDSHAKE_IDENTITY_TRUSTED_KEY_ED25519",
        "STLS_HANDSHAKE_IDENTITY_TRUSTED_KEY_MLDSA",
    ):
        os.environ.pop(name, None)
    for env_name, value in keys.items():
        os.environ[env_name] = value


async def scenario_1_correct_key_succeeds() -> None:
    print("\n--- Scenario 1: correct trusted key configured (issue #99) ---")
    keys = json.loads((HERE / "client_keys.json").read_text())
    _set_client_trusted_keys(keys)

    adapter = await create_pqc_a2a_transport(BASE_URL, client_id="demo-client")
    print(f"Handshake succeeded, session_id={adapter.session_id}")
    print("Server's long-term identity signature verified against the pinned key — OK.")

    envelope = adapter.transport.encrypt_message(
        A2AMessage(jsonrpc="2.0", method="messages/send", params={"message": {"parts": [{"type": "text", "text": "hello"}]}}, id=1).model_dump(exclude_none=True)
    )
    resp = await adapter.client.post(adapter._secure_url, json=envelope, headers={"X-A2A-Session-ID": adapter.session_id})
    decrypted = adapter.transport.decrypt_message(resp.json())
    print(f"Server replied: {decrypted.result}")
    await adapter.close()


async def scenario_2_replay_rejected() -> None:
    print("\n--- Scenario 2: exact replay of a captured envelope (issue #100) ---")
    keys = json.loads((HERE / "client_keys.json").read_text())
    _set_client_trusted_keys(keys)

    adapter = await create_pqc_a2a_transport(BASE_URL, client_id="demo-client")
    envelope = adapter.transport.encrypt_message(
        A2AMessage(jsonrpc="2.0", method="messages/send", params={"message": {"parts": [{"type": "text", "text": "replay me"}]}}, id=2).model_dump(exclude_none=True)
    )

    resp1 = await adapter.client.post(adapter._secure_url, json=envelope, headers={"X-A2A-Session-ID": adapter.session_id})
    print(f"First delivery: HTTP {resp1.status_code} — accepted")

    # The SAME envelope bytes, sent again — simulates a captured-and-
    # replayed message, not a second legitimate call (which would carry
    # a freshly-encrypted envelope with a different IV).
    resp2 = await adapter.client.post(adapter._secure_url, json=envelope, headers={"X-A2A-Session-ID": adapter.session_id})
    print(f"Second delivery (exact replay): HTTP {resp2.status_code} — {resp2.json()}")
    assert resp2.status_code >= 400, "expected the replay to be rejected"
    await adapter.close()


async def scenario_3_wrong_key_rejected() -> None:
    print("\n--- Scenario 3: WRONG trusted key configured (simulated MITM/misconfiguration) ---")
    _, bogus_pub = ed25519_generate_keypair()  # NOT the server's real public key
    _set_client_trusted_keys({"STLS_HANDSHAKE_IDENTITY_TRUSTED_KEY_ED25519": base64.b64encode(bogus_pub).decode()})

    try:
        await create_pqc_a2a_transport(BASE_URL, client_id="demo-client")
        print("UNEXPECTED: handshake succeeded with the wrong trusted key!")
    except RuntimeError as exc:
        print(f"Handshake correctly REJECTED: {exc}")


async def main() -> None:
    await scenario_1_correct_key_succeeds()
    await scenario_2_replay_rejected()
    await scenario_3_wrong_key_rejected()


if __name__ == "__main__":
    asyncio.run(main())

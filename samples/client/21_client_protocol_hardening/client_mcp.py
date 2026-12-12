"""
client_mcp.py — 21_client_protocol_hardening
-------------------------------------------------
Python MCP client — CROSS-LANGUAGE: targets the NODE MCP server
(../../server/21_server_protocol_hardening/server_mcp.ts, default port
8023), proving issues #99/#106/#100 behave identically when client and
server are written in different languages. The reverse direction
(Node client -> Python server) is client_mcp.ts against server_mcp.py
(port 8022) — see that file.

Same three scenarios as client.py (A2A), run against MCP instead:
  1. Correct trusted key (issue #99) -> handshake succeeds, a real
     tool call round-trips through the official MCP SDK client.
  2. The exact same encrypted envelope sent twice (issue #100) ->
     second delivery rejected. Built and sent manually (bypassing the
     SDK's own request plumbing, via a raw httpx POST) so the exact
     same ciphertext bytes can be replayed — the Node server's
     stateless mode accepts a bare tools/call with no preceding
     initialize, so no handshake dance is needed to craft it.
  3. Wrong trusted key -> handshake rejected outright.

Run (after `python bootstrap_keys.py` in the server directory, and
after starting server_mcp.ts there — `npm install && npx tsx
server_mcp.ts`):
    python client_mcp.py
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
from pathlib import Path

import httpx
from dotenv import load_dotenv

load_dotenv()

HERE = Path(__file__).parent
BASE_URL = os.getenv("SERVER_URL", "http://localhost:8023")

from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

from stls_core import HEADER_SESSION_ID, StlsHandshakeFailed
from stls_core.stls_core_handshake_identity import ed25519_generate_keypair
from stls_mcp import perform_pqc_client_handshake, stls_httpx_factory


def _set_client_trusted_keys(keys: dict[str, str]) -> None:
    for name in (
        "STLS_HANDSHAKE_IDENTITY_TRUSTED_KEY_ED25519",
        "STLS_HANDSHAKE_IDENTITY_TRUSTED_KEY_MLDSA",
    ):
        os.environ.pop(name, None)
    for env_name, value in keys.items():
        os.environ[env_name] = value


async def scenario_1_correct_key_succeeds() -> None:
    print("\n--- Scenario 1 (MCP, Python->Node): correct trusted key configured (issue #99) ---")
    keys = json.loads((HERE / "client_keys.json").read_text())
    _set_client_trusted_keys(keys)

    session_id, transport = await perform_pqc_client_handshake(BASE_URL, client_id="demo-client-py")
    print(f"Handshake succeeded, session_id={session_id}")
    print("Server's long-term identity signature verified against the pinned key — OK.")

    factory = stls_httpx_factory(session_id, transport)
    async with streamablehttp_client(url=f"{BASE_URL}/mcp-stls", httpx_client_factory=factory) as (read_stream, write_stream, _):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()
            result = await session.call_tool("echo", {"message": "hello"})
            print(f"Server replied: {result.content[0].text}")


async def scenario_2_replay_rejected() -> None:
    print("\n--- Scenario 2 (MCP, Python->Node): exact replay of a captured envelope (issue #100) ---")
    keys = json.loads((HERE / "client_keys.json").read_text())
    _set_client_trusted_keys(keys)

    session_id, transport = await perform_pqc_client_handshake(BASE_URL, client_id="demo-client-py")

    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "echo", "arguments": {"message": "replay me"}}}
    envelope = transport.encrypt_json(body)

    headers = {"content-type": "application/json", "accept": "application/json, text/event-stream", HEADER_SESSION_ID: session_id}

    async with httpx.AsyncClient() as client:
        resp1 = await client.post(f"{BASE_URL}/mcp-stls", json=envelope, headers=headers)
        print(f"First delivery: HTTP {resp1.status_code} — accepted")

        # The SAME envelope bytes, sent again.
        resp2 = await client.post(f"{BASE_URL}/mcp-stls", json=envelope, headers=headers)
        print(f"Second delivery (exact replay): HTTP {resp2.status_code} — {resp2.text}")
        assert resp2.status_code >= 400, "expected the replay to be rejected"


async def scenario_3_wrong_key_rejected() -> None:
    print("\n--- Scenario 3 (MCP, Python->Node): WRONG trusted key configured (simulated MITM/misconfiguration) ---")
    _, bogus_pub = ed25519_generate_keypair()  # NOT the server's real public key
    _set_client_trusted_keys({"STLS_HANDSHAKE_IDENTITY_TRUSTED_KEY_ED25519": base64.b64encode(bogus_pub).decode()})

    try:
        await perform_pqc_client_handshake(BASE_URL, client_id="demo-client-py")
        print("UNEXPECTED: handshake succeeded with the wrong trusted key!")
    except StlsHandshakeFailed as exc:
        print(f"Handshake correctly REJECTED: {exc}")


async def main() -> None:
    await scenario_1_correct_key_succeeds()
    await scenario_2_replay_rejected()
    await scenario_3_wrong_key_rejected()


if __name__ == "__main__":
    asyncio.run(main())

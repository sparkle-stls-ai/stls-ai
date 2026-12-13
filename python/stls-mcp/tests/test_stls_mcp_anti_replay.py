"""
test_stls_mcp_anti_replay.py
-------------------------------
Confirms StlsMcpMiddleware actually wires in AntiReplayWindowBase
(issue #100): an encrypted envelope captured off the wire and resent
verbatim (same IV) is rejected on the second delivery, while two
DIFFERENT encryptions of the same logical message (fresh IV each time,
exactly what a real client naturally produces) both succeed.

Uses httpx.ASGITransport to run StlsMcpMiddleware itself (not a mock of
its JSON shape), same pattern as test_stls_mcp_transport_retry.py.

Coverage:
  A01 — anti_replay=None (default): the exact same envelope can be
        "replayed" without being rejected — confirms the check is truly
        opt-in, zero behavior change when unset
  A02 — anti_replay configured: resending the EXACT same envelope bytes
        is rejected on the second delivery
  A03 — anti_replay configured: two FRESH encryptions of the same
        logical payload (different IV each) both succeed — the check
        is per-IV, not per-payload-content
  A04 — a replay on one session_id does not affect an unrelated session
"""

from __future__ import annotations

import json

import httpx
import pytest

from stls_core.stls_core_anti_replay import InMemoryAntiReplayWindow
from stls_core.stls_core_session import InMemorySessionCache
from stls_core.stls_core_crypto import StlsTransport

from stls_mcp.stls_mcp_constants import MCP_PLAIN_PATH
from stls_mcp.stls_mcp_middleware import StlsMcpMiddleware

KEY1 = b"\x01" * 32
SID1 = "session-aaaa"
SID2 = "session-bbbb"
KID1 = "kid-aaa"


async def _echo_plain_app(scope, receive, send):
    body = b""
    more_body = True
    while more_body:
        message = await receive()
        body += message.get("body", b"")
        more_body = message.get("more_body", False)
    payload = json.loads(body) if body else {}
    response_body = json.dumps({"jsonrpc": "2.0", "result": payload, "id": payload.get("id")}).encode()
    await send({
        "type": "http.response.start", "status": 200,
        "headers": [(b"content-type", b"application/json")],
    })
    await send({"type": "http.response.body", "body": response_body, "more_body": False})


async def _post_envelope(client: httpx.AsyncClient, session_id: str, envelope: dict) -> httpx.Response:
    return await client.post(
        "http://testserver/mcp-stls",
        json=envelope,
        headers={"X-STLS-Session-ID": session_id},
    )


async def test_A01_no_anti_replay_configured_allows_resend():
    cache = InMemorySessionCache(max_size=10, ttl_seconds=60)
    await cache.put(SID1, KID1, KEY1)
    transport = StlsTransport(session_key=KEY1, session_id=SID1)

    middleware = StlsMcpMiddleware(_echo_plain_app, cache, anti_replay=None)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=middleware)) as client:
        envelope = transport.encrypt_json({"jsonrpc": "2.0", "method": "ping", "id": 1})
        r1 = await _post_envelope(client, SID1, envelope)
        r2 = await _post_envelope(client, SID1, envelope)
    assert r1.status_code == 200
    assert r2.status_code == 200  # anti_replay disabled — no rejection


async def test_A02_exact_replay_rejected_on_second_delivery():
    cache = InMemorySessionCache(max_size=10, ttl_seconds=60)
    await cache.put(SID1, KID1, KEY1)
    transport = StlsTransport(session_key=KEY1, session_id=SID1)

    middleware = StlsMcpMiddleware(_echo_plain_app, cache, anti_replay=InMemoryAntiReplayWindow())
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=middleware)) as client:
        envelope = transport.encrypt_json({"jsonrpc": "2.0", "method": "ping", "id": 1})
        r1 = await _post_envelope(client, SID1, envelope)
        r2 = await _post_envelope(client, SID1, envelope)
    assert r1.status_code == 200
    assert r2.status_code == 400
    assert "Replay detected" in r2.json()["error"]["message"]


async def test_A03_two_fresh_encryptions_of_same_payload_both_succeed():
    cache = InMemorySessionCache(max_size=10, ttl_seconds=60)
    await cache.put(SID1, KID1, KEY1)
    transport = StlsTransport(session_key=KEY1, session_id=SID1)

    middleware = StlsMcpMiddleware(_echo_plain_app, cache, anti_replay=InMemoryAntiReplayWindow())
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=middleware)) as client:
        envelope_1 = transport.encrypt_json({"jsonrpc": "2.0", "method": "ping", "id": 1})
        envelope_2 = transport.encrypt_json({"jsonrpc": "2.0", "method": "ping", "id": 1})
        assert envelope_1["iv"] != envelope_2["iv"]  # sanity: genuinely fresh IVs
        r1 = await _post_envelope(client, SID1, envelope_1)
        r2 = await _post_envelope(client, SID1, envelope_2)
    assert r1.status_code == 200
    assert r2.status_code == 200


async def test_A04_replay_on_one_session_does_not_affect_another():
    cache = InMemorySessionCache(max_size=10, ttl_seconds=60)
    await cache.put(SID1, KID1, KEY1)
    await cache.put(SID2, "kid-bbb", KEY1)
    transport_1 = StlsTransport(session_key=KEY1, session_id=SID1)
    transport_2 = StlsTransport(session_key=KEY1, session_id=SID2)

    shared_window = InMemoryAntiReplayWindow()
    middleware = StlsMcpMiddleware(_echo_plain_app, cache, anti_replay=shared_window)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=middleware)) as client:
        envelope_1 = transport_1.encrypt_json({"jsonrpc": "2.0", "method": "ping", "id": 1})
        r1 = await _post_envelope(client, SID1, envelope_1)
        r1_replay = await _post_envelope(client, SID1, envelope_1)

        envelope_2 = transport_2.encrypt_json({"jsonrpc": "2.0", "method": "ping", "id": 1})
        r2 = await _post_envelope(client, SID2, envelope_2)
    assert r1.status_code == 200
    assert r1_replay.status_code == 400
    assert r2.status_code == 200  # different session_id — unaffected by SID1's replay

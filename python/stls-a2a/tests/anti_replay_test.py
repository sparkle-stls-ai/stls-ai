"""
anti_replay_test.py
---------------------
Confirms SecureA2AHTTPMiddleware actually wires in AntiReplayWindowBase
(issue #100): an encrypted envelope captured off the wire and resent
verbatim (same IV) is rejected on the second delivery to
process_secure_request()/process_secure_stream(), while two DIFFERENT
encryptions of the same logical message (fresh IV each time, exactly
what a real client naturally produces) both succeed.

Drives process_secure_request()/process_secure_stream() directly — the
exact methods create_secure_a2a_endpoint()'s ASGI route handlers call —
with a real SecureA2AHTTPMiddleware, a real SecureA2ATransport (genuine
AES-256-GCM, not a mock), and a real agent adapter (MockAgent, via
create_adapter), same style as identity_presentation_test.py's
lower-level tests.

Coverage:
  B01 — anti_replay=None (default): the exact same envelope can be
        resent to process_secure_request() without being rejected
  B02 — anti_replay configured: resending the EXACT same envelope is
        rejected (ValueError) on the second delivery
  B03 — anti_replay configured: two FRESH encryptions of the same
        logical payload both succeed
  B04 — process_secure_stream(): an exact replay yields an SSE error
        event instead of a decrypted stream
"""

from __future__ import annotations

import pytest

from stls_a2a.stls_a2a_adapters import create_adapter
from stls_a2a.stls_a2a_integration import SecureA2AHTTPMiddleware
from stls_a2a.stls_a2a_transport import SecureA2ATransport
from stls_core import KeySessionProvider, KeySessionProviderFactory
from stls_core.stls_core_anti_replay import InMemoryAntiReplayWindow

from mock_agent import MockAgent

SID1 = "session-aaaa"
KID1 = "kid-aaa"
KEY1 = b"\x03" * 32

_KEY_SESSION_PROVIDER: KeySessionProvider = KeySessionProviderFactory().get_session_provider(
    session_type=KeySessionProvider.KeySessionProviderType.SERVER, port=0,
)


async def _build_middleware(anti_replay=None) -> SecureA2AHTTPMiddleware:
    calculator = MockAgent(name="calculator", system_instruction="Performs calculations")

    async def calculator_handler(request):
        from stls_a2a import AgentResponse
        result = await calculator.process_message(request.method, request.params)
        return AgentResponse(result=result, id=request.id)

    adapter = create_adapter(calculator_handler, framework="custom")
    middleware = SecureA2AHTTPMiddleware(
        _KEY_SESSION_PROVIDER, adapter, anti_replay=anti_replay,
    )
    await middleware.sessions.put(SID1, KID1, KEY1)
    return middleware


def _encrypt_ping(transport: SecureA2ATransport) -> dict:
    from stls_a2a.stls_a2a_transport import A2AMessage
    return transport.encrypt_message(
        A2AMessage(jsonrpc="2.0", method="get_info", params={}, id=1).model_dump(exclude_none=True)
    )


async def test_B01_no_anti_replay_configured_allows_resend():
    middleware = await _build_middleware(anti_replay=None)
    transport = SecureA2ATransport(session_key=KEY1, session_id=SID1)
    envelope = _encrypt_ping(transport)

    r1 = await middleware.process_secure_request(envelope)
    r2 = await middleware.process_secure_request(envelope)
    assert r1 and r2  # both succeed — no rejection when disabled


async def test_B02_exact_replay_rejected_on_second_delivery():
    middleware = await _build_middleware(anti_replay=InMemoryAntiReplayWindow())
    transport = SecureA2ATransport(session_key=KEY1, session_id=SID1)
    envelope = _encrypt_ping(transport)

    r1 = await middleware.process_secure_request(envelope)
    assert r1
    with pytest.raises(ValueError, match="Replay detected"):
        await middleware.process_secure_request(envelope)


async def test_B03_two_fresh_encryptions_both_succeed():
    middleware = await _build_middleware(anti_replay=InMemoryAntiReplayWindow())
    transport = SecureA2ATransport(session_key=KEY1, session_id=SID1)
    envelope_1 = _encrypt_ping(transport)
    envelope_2 = _encrypt_ping(transport)
    assert envelope_1["iv"] != envelope_2["iv"]

    r1 = await middleware.process_secure_request(envelope_1)
    r2 = await middleware.process_secure_request(envelope_2)
    assert r1 and r2


async def test_B04_stream_replay_yields_sse_error():
    middleware = await _build_middleware(anti_replay=InMemoryAntiReplayWindow())
    transport = SecureA2ATransport(session_key=KEY1, session_id=SID1)
    envelope = _encrypt_ping(transport)

    # First delivery via the stream path: drains the async generator.
    events_1 = [chunk async for chunk in middleware.process_secure_stream(envelope)]
    assert events_1  # some SSE output produced (method rejected downstream is fine — not what's under test)

    events_2 = [chunk async for chunk in middleware.process_secure_stream(envelope)]
    combined = "".join(events_2)
    assert "Replay detected" in combined

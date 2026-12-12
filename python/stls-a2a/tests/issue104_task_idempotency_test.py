"""
issue104_task_idempotency_test.py
-----------------------------------
Regression tests for issue #104: taskId idempotency made the default
(not opt-in) for messages/send and messages/sendStream, with an atomic
TaskStore.get_or_create() closing the check-then-create TOCTOU a plain
get() then create() had.

Covers:
  1. Two messages/send calls with NO taskId create two separate Tasks
     and run the agent twice — the ordinary "two distinct operations"
     case, nothing to deduplicate against.
  2. Two messages/send calls with the SAME client-supplied taskId: the
     second is an idempotent hit — returns the first Task's result
     WITHOUT re-invoking the agent a second time.
  3. Same idempotency for messages/sendStream (the SSE path): a replay
     with the same taskId attaches to (and replays the terminal state
     of) the already-completed Task instead of re-invoking the agent.
  4. Concurrent messages/send calls carrying the SAME client-supplied
     taskId: exactly one reaches the agent — the TOCTOU gap a plain
     get()-then-create() had is closed by get_or_create().
  5. SecureA2ATransportAdapter._ensure_task_id: a caller that never set
     params["taskId"] for messages/send or messages/sendStream still
     gets one injected before the message is encrypted — this is what
     makes idempotency server-DEFAULT rather than caller-opt-in. A
     caller-supplied taskId is left untouched. A taskId is NOT invented
     for methods that reference an existing task (tasks/get).
"""

from __future__ import annotations

import asyncio
import json

import httpx
from fastapi import FastAPI

from stls_a2a import (
    AgentResponse,
    KeySessionProvider,
    KeySessionProviderFactory,
    create_secure_a2a_endpoint,
    start_task_store_cleanup,
)
from stls_a2a.stls_a2a_integration import SecureA2ATransportAdapter

_KEY_SESSION_PROVIDER: KeySessionProvider = KeySessionProviderFactory().get_session_provider(
    session_type=KeySessionProvider.KeySessionProviderType.SERVER, port=0
)


class _CountingAgent:
    """Records every request it's actually invoked with, so a test can
    assert an idempotent retry never reaches this far a second time."""

    def __init__(self):
        self.calls: list[dict] = []

    async def handle(self, request):
        self.calls.append(dict(request.params or {}))
        parts = (request.params or {}).get("message", {}).get("parts", [])
        text = next((p.get("text") for p in parts if p.get("type") == "text"), "")
        return AgentResponse(result={"echo": text, "call_count": len(self.calls)}, id=request.id)


def _build_app(agent: _CountingAgent) -> FastAPI:
    app = FastAPI(title="issue104 test app")
    start_task_store_cleanup(app=app)
    create_secure_a2a_endpoint(
        app=app,
        agent=agent.handle,
        key_session_provider=_KEY_SESSION_PROVIDER,
        path="/secure-a2a",
        framework="custom",
        enable_plain_endpoint=True,
    )
    return app


def _client(app: FastAPI) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


async def _rpc(client: httpx.AsyncClient, method: str, params: dict, rpc_id: int = 1) -> dict:
    resp = await client.post(
        "/a2a",
        json={"jsonrpc": "2.0", "method": method, "params": params, "id": rpc_id},
    )
    resp.raise_for_status()
    return resp.json()


async def _sse_events(client: httpx.AsyncClient, method: str, params: dict, rpc_id: int = 1) -> list[dict]:
    events: list[dict] = []
    async with client.stream(
        "POST", "/a2a/stream",
        json={"jsonrpc": "2.0", "method": method, "params": params, "id": rpc_id},
    ) as resp:
        resp.raise_for_status()
        async for line in resp.aiter_lines():
            line = line.strip()
            if line.startswith("data:"):
                events.append(json.loads(line[len("data:"):].strip()))
    return events


def _text_message(text: str, **extra_params) -> dict:
    return {"message": {"parts": [{"type": "text", "text": text}]}, **extra_params}


# ── 1. No taskId: two distinct operations, two distinct Tasks ──────────────

async def test_messages_send_without_task_id_creates_two_separate_tasks():
    agent = _CountingAgent()
    app = _build_app(agent)
    async with _client(app) as client:
        first = await _rpc(client, "messages/send", _text_message("hello"))
        second = await _rpc(client, "messages/send", _text_message("hello"))

    assert first["result"]["taskId"] != second["result"]["taskId"]
    assert len(agent.calls) == 2


# ── 2. Same client-supplied taskId: idempotent, agent runs once ────────────

async def test_messages_send_same_task_id_is_idempotent():
    agent = _CountingAgent()
    app = _build_app(agent)
    async with _client(app) as client:
        first = await _rpc(client, "messages/send", _text_message("hello", taskId="retry-1"))
        second = await _rpc(client, "messages/send", _text_message("hello", taskId="retry-1"))

    assert first["result"]["taskId"] == "retry-1"
    assert second["result"]["taskId"] == "retry-1"
    # Same stored Task returned both times — NOT reprocessed.
    assert first["result"] == second["result"]
    assert len(agent.calls) == 1


async def test_messages_send_different_task_ids_both_run():
    """Sanity check the idempotency check isn't accidentally global:
    two DIFFERENT client-supplied taskIds are two distinct operations."""
    agent = _CountingAgent()
    app = _build_app(agent)
    async with _client(app) as client:
        await _rpc(client, "messages/send", _text_message("hello", taskId="op-a"))
        await _rpc(client, "messages/send", _text_message("world", taskId="op-b"))

    assert len(agent.calls) == 2


# ── 3. Streaming path: same idempotency via messages/sendStream ───────────

async def test_messages_send_stream_same_task_id_is_idempotent():
    agent = _CountingAgent()
    app = _build_app(agent)
    async with _client(app) as client:
        first_events = await _sse_events(
            client, "messages/sendStream", _text_message("hello", taskId="retry-stream-1")
        )
        second_events = await _sse_events(
            client, "messages/sendStream", _text_message("hello", taskId="retry-stream-1")
        )

    def _final_status(events: list[dict]) -> dict:
        return next(
            e["result"] for e in events
            if e["result"].get("status", {}).get("state") == "completed"
        )

    first_final = _final_status(first_events)
    second_final = _final_status(second_events)
    assert first_final["taskId"] == second_final["taskId"] == "retry-stream-1"
    # The agent's .stream() (→ invoke() fallback) ran exactly once — the
    # second call attached to the already-completed Task instead
    # (_stream_task_subscribe's terminal-replay branch).
    assert len(agent.calls) == 1


# ── 4. Concurrent retries racing the same taskId ───────────────────────────

async def test_messages_send_concurrent_same_task_id_runs_agent_once():
    """
    Simulates a client that, after an ambiguous 503, retries
    messages/send with the SAME client-generated taskId while the
    original (slow) attempt is still in flight — both requests reach
    the server at roughly the same time. Exactly one must reach the
    agent; the TOCTOU gap a plain get()-then-create() had would let
    both through.
    """
    agent = _CountingAgent()
    app = _build_app(agent)
    async with _client(app) as client:
        results = await asyncio.gather(
            _rpc(client, "messages/send", _text_message("hello", taskId="race-1"), rpc_id=1),
            _rpc(client, "messages/send", _text_message("hello", taskId="race-1"), rpc_id=2),
        )

    assert len(agent.calls) == 1
    assert results[0]["result"]["taskId"] == results[1]["result"]["taskId"] == "race-1"


# ── 5. Client-side auto-injection (_ensure_task_id) ─────────────────────────

def test_ensure_task_id_injects_for_send_when_missing():
    params = SecureA2ATransportAdapter._ensure_task_id({"message": {}}, "messages/send")
    assert params.get("taskId")


def test_ensure_task_id_injects_for_send_stream_when_missing():
    params = SecureA2ATransportAdapter._ensure_task_id({"message": {}}, "messages/sendStream")
    assert params.get("taskId")


def test_ensure_task_id_leaves_caller_supplied_id_untouched():
    params = SecureA2ATransportAdapter._ensure_task_id({"taskId": "caller-chosen"}, "messages/send")
    assert params["taskId"] == "caller-chosen"


def test_ensure_task_id_does_not_invent_one_for_non_creating_methods():
    params = SecureA2ATransportAdapter._ensure_task_id({"taskId": "existing"}, "tasks/get")
    assert params == {"taskId": "existing"}

    params_none = SecureA2ATransportAdapter._ensure_task_id({}, "tasks/get")
    assert "taskId" not in params_none


def test_ensure_task_id_handles_none_params():
    params = SecureA2ATransportAdapter._ensure_task_id(None, "messages/send")
    assert params.get("taskId")

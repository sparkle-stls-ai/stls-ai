"""
identity_presentation_test.py
-------------------------------
Regression suite for issue #15 gap #1: the DID/VC identity-presentation
hook added to SecureA2AHTTPMiddleware/create_secure_a2a_endpoint
(`identity_verifier=`). Same in-process ASGI style as
a2a_protocol_conformance_test.py (real FastAPI app, httpx.ASGITransport,
no network, no real infra) — kept as a separate file because it's a
different issue/concern, not a protocol-conformance gap.

This suite does NOT exercise real stls-identity crypto (Sentinel,
VerifiablePresentation) — that lives in
python/stls-identity/tests/test_request_verifier.py. Here
`identity_verifier` is a minimal fake duck-typed object, exactly the
shape stls-a2a itself expects (`async def verify_request(request, *,
challenge) -> result` with `.ok`/`.error`) — proving the hook's wiring
and off-by-default guarantee, independent of any particular identity
backend.

Covers:
  1. No identity_verifier configured (the default) → the identity check
     never fires, confirmed by the absence of ERR_IDENTITY_CHALLENGE_REQUIRED
     on a request that has no session at all either.
  2. identity_verifier configured, no X-STLS-Identity-Presentation header
     yet → 401 + ERR_IDENTITY_CHALLENGE_REQUIRED (-32005) + a challenge.
  3. Same session, header now present, fake verifier returns ok → the
     identity check passes (request proceeds past it — it then fails
     for an unrelated reason, since no real encrypted session exists in
     this suite; what matters is that it's no longer the identity error).
  4. Same flow, fake verifier returns not-ok → 401, distinct error code
     from the challenge-required one.
  5. STLSHttpxTransport's client-side retry-once (sync and SSE paths):
     a fake adapter/session-manager raises the challenge-required shape
     exactly once, identity_challenge_handler is called with the right
     challenge, and the retried call succeeds — mirrors
     _ERR_SESSION_EXPIRED's own retry-once test coverage, isolated from
     real crypto/network (that full round trip is the sample, not a
     unit test).
  6. Regression, found while building samples/server/19_identity_presentation
     (unrelated to identity itself — create_secure_a2a_endpoint() crashed
     for EVERY agent, not just identity ones): enable_plain_endpoint=False
     together with a non-None base_url used to raise TypeError
     ("can only concatenate str (not 'NoneType') to str") building the
     AgentCard's plain url. Tracked and fixed in this same issue/branch.
  7. _check_auth_async's refactor must not change the api_key_manager-
     success path when identity_verifier is None.
"""

import json
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from stls_a2a import (
    AgentResponse,
    KeySessionProvider,
    KeySessionProviderFactory,
    create_secure_a2a_endpoint,
    identity_challenge_from_response,
    start_task_store_cleanup,
)
from stls_a2a.stls_a2a_adapters_model import ERR_IDENTITY_CHALLENGE_REQUIRED, ERR_SESSION_EXPIRED
from stls_a2a.stls_a2a_secure_remote import STLSHttpxTransport
from mock_agent import MockAgent


def _error_info(body: dict) -> tuple[Any, str]:
    """
    secure_a2a_handler returns two different error shapes depending on
    where a request fails: the JSON-RPC {'error': {'code', 'message'}}
    dict used by the identity/session-expired checks, or a plain
    {'error': '<str>'} blob for generic exceptions (e.g. a decryption
    failure past the identity check, expected in this suite since no
    real encrypted session exists). Normalizes both into (code, message).
    """
    error = body.get("error")
    if isinstance(error, dict):
        return error.get("code"), error.get("message", "")
    return None, str(error)


class FakeIdentityVerifier:
    """Minimal duck-typed stand-in for stls-identity's bridge — only
    what SecureA2AHTTPMiddleware._check_identity_async() actually calls."""

    def __init__(self, ok: bool = True, *, requestor_did=None, grantor_did=None, scope=None):
        self.ok = ok
        self.calls: list[str] = []
        self._requestor_did = requestor_did
        self._grantor_did = grantor_did
        self._scope = scope

    async def verify_request(self, request, *, challenge: str):
        self.calls.append(challenge)

        class _Result:
            pass

        r = _Result()
        r.ok = self.ok
        r.error = None if self.ok else "fake rejection"
        r.requestor_did = self._requestor_did
        r.grantor_did = self._grantor_did
        r.scope = self._scope
        return r


_KEY_SESSION_PROVIDER: KeySessionProvider = KeySessionProviderFactory().get_session_provider(
    session_type=KeySessionProvider.KeySessionProviderType.SERVER, port=0
)


def _build_app(identity_verifier=None, api_key_manager=None) -> FastAPI:
    app = FastAPI(title="identity presentation test app")
    start_task_store_cleanup(app=app)

    calculator = MockAgent(name="calculator", system_instruction="Performs mathematical calculations")

    async def calculator_handler(request):
        result = await calculator.process_message(request.method, request.params)
        return AgentResponse(result=result, id=request.id)

    create_secure_a2a_endpoint(
        app=app,
        agent=calculator_handler,
        key_session_provider=_KEY_SESSION_PROVIDER,
        path="/secure-a2a",
        framework="custom",
        enable_plain_endpoint=False,
        api_key_manager=api_key_manager,
        identity_verifier=identity_verifier,
    )
    return app


def _client(app: FastAPI) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


async def test_off_by_default():
    app = _build_app(identity_verifier=None)
    async with _client(app) as client:
        resp = await client.post(
            "/secure-a2a",
            json={"session_id": "unknown-session", "ciphertext": "irrelevant"},
            headers={"X-A2A-Session-ID": "unknown-session"},
        )
        body = resp.json()
        code, _ = _error_info(body)
        assert code != ERR_IDENTITY_CHALLENGE_REQUIRED, body


async def test_challenge_required():
    verifier = FakeIdentityVerifier(ok=True)
    app = _build_app(identity_verifier=verifier)
    async with _client(app) as client:
        resp = await client.post(
            "/secure-a2a",
            json={"session_id": "sess-A", "ciphertext": "irrelevant"},
            headers={"X-A2A-Session-ID": "sess-A"},
        )
        body = resp.json()
        error = body.get("error", {})
        assert resp.status_code == 401
        assert error.get("code") == ERR_IDENTITY_CHALLENGE_REQUIRED
        assert error.get("challenge")
        # Challenge issuance doesn't need the verifier at all.
        assert verifier.calls == []


async def test_accepted_presentation_passes_identity_check():
    verifier = FakeIdentityVerifier(ok=True)
    app = _build_app(identity_verifier=verifier)
    async with _client(app) as client:
        # First call: get the challenge for this session.
        resp1 = await client.post(
            "/secure-a2a",
            json={"session_id": "sess-B", "ciphertext": "irrelevant"},
            headers={"X-A2A-Session-ID": "sess-B"},
        )
        challenge = resp1.json()["error"]["challenge"]

        # Second call: present (a fake) VP header — the fake verifier
        # accepts unconditionally, regardless of its content.
        resp2 = await client.post(
            "/secure-a2a",
            json={"session_id": "sess-B", "ciphertext": "irrelevant"},
            headers={
                "X-A2A-Session-ID": "sess-B",
                "X-STLS-Identity-Presentation": "ZmFrZS12cA==",
            },
        )
        body2 = resp2.json()
        code2, message2 = _error_info(body2)
        assert code2 != ERR_IDENTITY_CHALLENGE_REQUIRED, body2
        assert message2 != "Unauthorized: invalid identity presentation", body2
        assert verifier.calls == [challenge]


def _make_request(headers: dict[str, str]):
    """Minimal real starlette.requests.Request (not a duck-typed fake):
    _extract_http_context() needs a genuine `.state`, which only a real
    Request provides. No decrypt/agent round trip involved — this
    drives SecureA2AHTTPMiddleware's own methods directly, the same
    pair (_check_identity_async then _extract_http_context) the ASGI
    handlers call in sequence on the live path."""
    from starlette.requests import Request as _StarletteRequest

    scope = {
        "type": "http", "method": "POST", "path": "/secure-a2a",
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
    }

    async def _receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    return _StarletteRequest(scope, _receive)


async def test_verified_scope_reaches_extracted_context():
    """
    Issue #74: the verified credential used to be discarded the moment
    .ok was True — nothing downstream of the identity gate ever saw
    WHAT was verified. This proves the fix: once _check_identity_async()
    succeeds, _extract_http_context() (called right after it on the
    live path, same request object) surfaces requestor/grantor DIDs
    and the OperationalCredential's own scope, for a custom-framework
    handler (or MCP tool, one layer further down) to act on.
    """
    from stls_a2a.stls_a2a_integration import SecureA2AHTTPMiddleware

    verifier = FakeIdentityVerifier(
        ok=True, requestor_did="did:web:b.example.com:agents:042",
        grantor_did="did:web:sofia.sparkle.example.com:agents:099",
        scope={"action": "reroute_traffic", "segment": "MER-SEG-7"},
    )
    middleware = SecureA2AHTTPMiddleware(_KEY_SESSION_PROVIDER, identity_verifier=verifier)

    challenge_request = _make_request({"X-A2A-Session-ID": "sess-scope"})
    denial = await middleware._check_identity_async(challenge_request)
    assert denial is not None  # first call: challenge required, no presentation yet

    presentation_request = _make_request({
        "X-A2A-Session-ID": "sess-scope",
        "X-STLS-Identity-Presentation": "ZmFrZS12cA==",
    })
    result = await middleware._check_identity_async(presentation_request)
    assert result is None  # the fake verifier accepts unconditionally

    ctx = middleware._extract_http_context(presentation_request)
    assert ctx["identity"] == {
        "requestor_did": "did:web:b.example.com:agents:042",
        "grantor_did": "did:web:sofia.sparkle.example.com:agents:099",
        "scope": {"action": "reroute_traffic", "segment": "MER-SEG-7"},
    }


async def test_rejected_presentation_is_denied():
    verifier = FakeIdentityVerifier(ok=False)
    app = _build_app(identity_verifier=verifier)
    async with _client(app) as client:
        resp1 = await client.post(
            "/secure-a2a",
            json={"session_id": "sess-C", "ciphertext": "irrelevant"},
            headers={"X-A2A-Session-ID": "sess-C"},
        )
        assert resp1.json()["error"]["challenge"]

        resp2 = await client.post(
            "/secure-a2a",
            json={"session_id": "sess-C", "ciphertext": "irrelevant"},
            headers={
                "X-A2A-Session-ID": "sess-C",
                "X-STLS-Identity-Presentation": "dGFtcGVyZWQ=",
            },
        )
        body2 = resp2.json()
        error2 = body2.get("error", {})
        assert resp2.status_code == 401
        assert error2.get("code") != ERR_IDENTITY_CHALLENGE_REQUIRED
        assert "identity" in error2.get("message", "")


# ---------------------------------------------------------------------------
# Regression: _check_auth_async's refactor must not change the
# api_key_manager-success path when identity_verifier is None (the
# original code returned None immediately on api_key_manager success;
# it now falls through to the identity check instead, which must still
# be a no-op when unconfigured — nothing else in this suite or in
# a2a_protocol_conformance_test.py configures api_key_manager, so this
# closes a real gap, not a redundant check).
# ---------------------------------------------------------------------------

class _FakeApiKeyManager:
    async def validate_request(self, request):
        class _Result:
            ok = True
        return _Result()


async def test_api_key_manager_success_still_falls_through_cleanly():
    app = _build_app(identity_verifier=None, api_key_manager=_FakeApiKeyManager())
    async with _client(app) as client:
        resp = await client.post(
            "/secure-a2a",
            json={"session_id": "sess-km", "ciphertext": "irrelevant"},
            headers={"X-A2A-Session-ID": "sess-km"},
        )
        code, _ = _error_info(resp.json())
        assert code != ERR_IDENTITY_CHALLENGE_REQUIRED, resp.text


# ---------------------------------------------------------------------------
# STLSHttpxTransport client-side retry-once (sync + SSE)
# ---------------------------------------------------------------------------

def _challenge_required_error(url: str) -> httpx.HTTPStatusError:
    req = httpx.Request("POST", url)
    resp = httpx.Response(
        401,
        request=req,
        json={
            "jsonrpc": "2.0",
            "error": {
                "code": ERR_IDENTITY_CHALLENGE_REQUIRED,
                "message": "Identity presentation required",
                "challenge": "chal-xyz",
            },
            "id": None,
        },
    )
    return httpx.HTTPStatusError("401", request=req, response=resp)


class _FakeAdapter:
    """Stands in for SecureA2ATransportAdapter: fails with the
    challenge-required shape exactly `fail_times` times, then succeeds
    — isolates STLSHttpxTransport's retry orchestration from real
    crypto/network (covered elsewhere: the earlier tests in this file,
    and the sample for the genuine end-to-end round trip)."""

    def __init__(self, fail_times: int = 1):
        self.fail_times = fail_times
        self.sync_calls = 0
        self.stream_calls = 0
        self.sync_headers_seen: list[dict] = []
        self.stream_headers_seen: list[dict] = []

    async def send_secure_message(self, payload, extra_headers=None):
        self.sync_calls += 1
        self.sync_headers_seen.append(dict(extra_headers or {}))
        if self.sync_calls <= self.fail_times:
            raise _challenge_required_error("http://test/secure-a2a")
        return {"jsonrpc": "2.0", "result": {"ok": True}, "id": payload.get("id")}

    async def stream_secure_message(self, payload, extra_headers=None):
        self.stream_calls += 1
        self.stream_headers_seen.append(dict(extra_headers or {}))
        if self.stream_calls <= self.fail_times:
            raise _challenge_required_error("http://test/secure-a2a/stream")
        yield {
            "event": "TaskStatusUpdateEvent",
            "taskId": "t1", "contextId": "c1", "status": "completed", "final": True,
        }


class _FakeSessionManager:
    def __init__(self, adapter: _FakeAdapter):
        self._adapter = adapter
        self.invalidate_calls: list[str] = []

    async def get_adapter(self, base_url: str):
        return self._adapter

    def invalidate(self, base_url: str) -> None:
        self.invalidate_calls.append(base_url)


async def test_client_retries_once_on_identity_challenge_sync():
    adapter = _FakeAdapter(fail_times=1)
    manager = _FakeSessionManager(adapter)
    seen_challenges: list[str] = []

    def handler(challenge: str) -> dict[str, str]:
        seen_challenges.append(challenge)
        return {"X-STLS-Identity-Presentation": "ZmFrZS12cA=="}

    transport = STLSHttpxTransport(manager, identity_challenge_handler=handler)
    request = httpx.Request(
        "POST", "http://test/secure-a2a",
        json={"jsonrpc": "2.0", "method": "messages/send", "params": {}, "id": 1},
    )

    resp = await transport.handle_async_request(request)

    assert resp.status_code == 200
    assert seen_challenges == ["chal-xyz"]
    assert adapter.sync_calls == 2
    assert "X-STLS-Identity-Presentation" in adapter.sync_headers_seen[-1]


async def test_client_retries_once_on_identity_challenge_stream():
    adapter = _FakeAdapter(fail_times=1)
    manager = _FakeSessionManager(adapter)
    seen_challenges: list[str] = []

    def handler(challenge: str) -> dict[str, str]:
        seen_challenges.append(challenge)
        return {"X-STLS-Identity-Presentation": "ZmFrZS12cA=="}

    transport = STLSHttpxTransport(manager, identity_challenge_handler=handler)
    request = httpx.Request(
        "POST", "http://test/secure-a2a",
        json={"jsonrpc": "2.0", "method": "messages/sendStream", "params": {}, "id": 1},
        headers={"Accept": "text/event-stream"},
    )

    resp = await transport.handle_async_request(request)

    assert resp.status_code == 200
    assert seen_challenges == ["chal-xyz"]
    assert adapter.stream_calls == 2
    assert "X-STLS-Identity-Presentation" in adapter.stream_headers_seen[-1]


# ---------------------------------------------------------------------------
# Regression: identity retry must not be "used up" permanently by an
# OLD session — a session-expiry retry hands the request a brand-new
# session that has never presented an identity, so it must get its own
# identity-challenge retry even if the old session already used one.
# Found in production against samples/server/sofia-admin's sofia-redis
# sub-agent (REQUIRE_IDENTITY_PRESENTATION=true + a short
# SESSION_KEY_MAX_AGE_SECONDS): identity-challenge → session-expired
# (on that same, already-stale session) → re-handshake → the NEW
# session's own identity-challenge-required 401 propagated all the way
# to the caller instead of being retried, because _identity_retried was
# incorrectly carried forward from the old session. Covers both the
# sync and the SSE path, mirroring the split already used above.
# ---------------------------------------------------------------------------

def _session_expired_error(url: str) -> httpx.HTTPStatusError:
    req = httpx.Request("POST", url)
    resp = httpx.Response(
        401,
        request=req,
        json={
            "jsonrpc": "2.0",
            "error": {"code": ERR_SESSION_EXPIRED, "message": "Session expired"},
            "id": None,
        },
    )
    return httpx.HTTPStatusError("401", request=req, response=resp)


class _FakeChainedAdapter:
    """Like _FakeAdapter, but scripted: call N acts out `errors[N-1]`
    (once past the list, succeeds) — lets a test reproduce an exact
    sequence of distinct error shapes instead of the same one repeated.

    Each scripted item is either an exception instance (raised — this is
    how BOTH identity-challenge-required and, on the sync path,
    session-expiry actually surface) or a dict (yielded as an SSE chunk
    and then the generator stops — this is how session-expiry surfaces
    on the *streaming* path specifically: by the time it's known, the
    200 SSE response hasn't committed yet, so _open_stream() detects it
    from the shape of the first yielded event rather than from a raised
    httpx.HTTPStatusError; see that method's own docstring)."""

    def __init__(self, errors: list, stream_url: str, sync_url: str):
        self._errors = errors
        self._stream_url = stream_url
        self._sync_url = sync_url
        self.sync_calls = 0
        self.stream_calls = 0
        self.sync_headers_seen: list[dict] = []
        self.stream_headers_seen: list[dict] = []

    async def send_secure_message(self, payload, extra_headers=None):
        self.sync_calls += 1
        self.sync_headers_seen.append(dict(extra_headers or {}))
        if self.sync_calls <= len(self._errors):
            raise self._errors[self.sync_calls - 1]
        return {"jsonrpc": "2.0", "result": {"ok": True}, "id": payload.get("id")}

    async def stream_secure_message(self, payload, extra_headers=None):
        self.stream_calls += 1
        self.stream_headers_seen.append(dict(extra_headers or {}))
        if self.stream_calls <= len(self._errors):
            action = self._errors[self.stream_calls - 1]
            if isinstance(action, dict):
                yield action
                return
            raise action
        yield {
            "event": "TaskStatusUpdateEvent",
            "taskId": "t1", "contextId": "c1", "status": "completed", "final": True,
        }


async def test_client_retries_identity_challenge_again_after_session_expiry_sync():
    url = "http://test/secure-a2a"
    # 3 scripted errors, not 2: identity-challenge (stale session) →
    # session-expiry (same stale session) → identity-challenge AGAIN,
    # this time from the brand-new session born from the re-handshake.
    # Without the fix, that third one is never retried (_identity_retried
    # stayed True across the re-handshake) and propagates as a bare 401
    # instead of reaching call 4, which succeeds.
    adapter = _FakeChainedAdapter(
        errors=[
            _challenge_required_error(url),
            _session_expired_error(url),
            _challenge_required_error(url),
        ],
        stream_url=url, sync_url=url,
    )
    manager = _FakeSessionManager(adapter)
    seen_challenges: list[str] = []

    def handler(challenge: str) -> dict[str, str]:
        seen_challenges.append(challenge)
        return {"X-STLS-Identity-Presentation": "ZmFrZS12cA=="}

    transport = STLSHttpxTransport(manager, identity_challenge_handler=handler)
    request = httpx.Request(
        "POST", url,
        json={"jsonrpc": "2.0", "method": "messages/send", "params": {}, "id": 1},
    )

    resp = await transport.handle_async_request(request)

    assert resp.status_code == 200
    # Once for the old (stale) session, once more for the brand-new one
    # born from the session-expiry re-handshake — NOT collapsed into one.
    assert seen_challenges == ["chal-xyz", "chal-xyz"]
    assert adapter.sync_calls == 4
    assert manager.invalidate_calls == [url]
    assert "X-STLS-Identity-Presentation" in adapter.sync_headers_seen[-1]


async def test_client_retries_identity_challenge_again_after_session_expiry_stream():
    url = "http://test/secure-a2a"
    # Streaming's session-expiry detection is chunk-shaped, not a raised
    # exception (see _FakeChainedAdapter's and _open_stream's own
    # docstrings) — so the script is 3 items, not 2: identity-challenge
    # (raised) on the stale session, then session-expiry (yielded chunk)
    # on that same stale session, then identity-challenge (raised) again
    # on the brand-new session born from the re-handshake. Call 4 succeeds.
    adapter = _FakeChainedAdapter(
        errors=[
            _challenge_required_error(url),
            {"event": "error", "code": ERR_SESSION_EXPIRED, "message": "Session expired"},
            _challenge_required_error(url),
        ],
        stream_url=url, sync_url=url,
    )
    manager = _FakeSessionManager(adapter)
    seen_challenges: list[str] = []

    def handler(challenge: str) -> dict[str, str]:
        seen_challenges.append(challenge)
        return {"X-STLS-Identity-Presentation": "ZmFrZS12cA=="}

    transport = STLSHttpxTransport(manager, identity_challenge_handler=handler)
    request = httpx.Request(
        "POST", url,
        json={"jsonrpc": "2.0", "method": "messages/sendStream", "params": {}, "id": 1},
        headers={"Accept": "text/event-stream"},
    )

    resp = await transport.handle_async_request(request)

    assert resp.status_code == 200
    assert seen_challenges == ["chal-xyz", "chal-xyz"]
    assert adapter.stream_calls == 4
    assert manager.invalidate_calls == [url]
    assert "X-STLS-Identity-Presentation" in adapter.stream_headers_seen[-1]


# ---------------------------------------------------------------------------
# Regression: enable_plain_endpoint=False + base_url used to crash
# ---------------------------------------------------------------------------

async def test_enable_plain_endpoint_false_with_base_url_does_not_crash():
    app = FastAPI(title="regression test app")
    start_task_store_cleanup(app=app)

    async def handler(request):
        return AgentResponse(result={}, id=request.id)

    path = "/agents/no-plain/secure-a2a"
    create_secure_a2a_endpoint(
        app=app,
        agent=handler,
        key_session_provider=_KEY_SESSION_PROVIDER,
        path=path,
        base_url="http://localhost:9999",
        framework="custom",
        enable_plain_endpoint=False,
    )

    card = app._a2a_agent_registry[path]
    # url is now ALWAYS populated with the conventional plain-style path
    # (even though no plain route is mounted for it — see
    # create_secure_a2a_endpoint's own comment on `plain_path` vs
    # `registered_plain_path`): the official a2a-sdk's client-side
    # AgentCard model requires `url`, and STLSHttpxTransport derives its
    # routing from this same conventional path regardless. The original
    # crash this test guards against (base_url + None) is still covered,
    # since that was a TypeError at this call, not a None-url assertion.
    assert card.url == "http://localhost:9999/agents/no-plain/a2a"
    assert card.secure_url == "http://localhost:9999/agents/no-plain/secure-a2a"


# ---------------------------------------------------------------------------
# Regression: identity_challenge_from_response() against a REAL unread
# httpx streaming response (found 2026-11-28 debugging
# samples/client/sofia-client-secure's own identity retry).
#
# Two distinct bugs stacked here, both real, both found against a real
# running server (the mocked _FakeAdapter tests above never exercise
# actual httpx `client.stream()` semantics):
#
#   1. response.json() on a 401 raised inside `async with
#      client.stream(...)` throws httpx.ResponseNotRead (the body is
#      never auto-read for a streamed request, unlike a plain
#      client.post()) — silently swallowed by this function's own bare
#      `except Exception: return None`, so it always returned None.
#      Fixed by making it async and always calling response.aread()
#      first.
#   2. aread() only works WHILE still inside the `async with
#      client.stream(...)` block that raised — by the time an
#      exception has propagated OUT of it (as it does by the time any
#      caller's `except httpx.HTTPStatusError` clause gets control),
#      the stream is already closed and aread() raises
#      httpx.StreamClosed instead (confirmed empirically — not just
#      "not yet read", genuinely too late to read). Fixed at the
#      source: SecureA2ATransportAdapter.stream_secure_message()
#      (stls_a2a_integration.py) now reads the body itself, inside the
#      same `async with` block, the moment raise_for_status() raises,
#      before re-raising — exactly what this test reproduces below.
# ---------------------------------------------------------------------------

async def test_identity_challenge_from_response_reads_a_real_unread_streaming_response():
    async def app(scope, receive, send):
        body = json.dumps({
            "jsonrpc": "2.0",
            "error": {
                "code": ERR_IDENTITY_CHALLENGE_REQUIRED,
                "message": "Identity presentation required",
                "challenge": "real-streaming-challenge",
            },
            "id": None,
        }).encode()
        await send({"type": "http.response.start", "status": 401, "headers": [(b"content-type", b"application/json")]})
        await send({"type": "http.response.body", "body": body})

    transport = httpx.ASGITransport(app=app)
    exc_response: httpx.Response | None = None
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        async with client.stream("POST", "/secure-a2a") as resp:
            assert not resp.is_stream_consumed  # the exact precondition that broke this before the fix
            try:
                resp.raise_for_status()
            except httpx.HTTPStatusError as exc:
                # Same read-before-propagating pattern now in
                # stream_secure_message() — reading here, still inside
                # this `async with` block, is what makes the content
                # survive past both nested blocks closing on the way out.
                await resp.aread()
                exc_response = exc.response

    assert exc_response is not None
    assert exc_response.is_closed  # both async-with blocks have exited by now
    challenge = await identity_challenge_from_response(exc_response)
    assert challenge == "real-streaming-challenge"

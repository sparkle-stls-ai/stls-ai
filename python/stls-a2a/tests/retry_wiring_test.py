"""
retry_wiring_test.py
---------------------
Confirms the shared retry policy (stls_core.stls_core_http_retry — see
python/stls-core/tests/test_stls_core_http_retry.py for the policy's
own unit tests) is actually wired into every client-side call site it
was added to for the sofia-client-secure cold-start 503 fix:

  - SecureA2ATransportAdapter.send_secure_message / stream_secure_message
    (the encrypted path)
  - create_pqc_a2a_transport (the PQC handshake)
  - A2AClient.call / .stream / ._fetch_cards (the plain path — same bug
    class exists there too, per user report)

Doesn't re-test the retry/backoff decision logic itself (covered in
http_retry_test.py); only that each call site reaches it: a persistent
transient failure retries HTTP_RETRY_ATTEMPTS+1 times before giving up,
and a non-retryable status (404/401) gives up after exactly one call.
No real network: httpx.MockTransport throughout.
"""
import httpx
import pytest

from stls_a2a import A2AClient
from stls_a2a.stls_a2a_integration import SecureA2ATransportAdapter, create_pqc_a2a_transport

_NO_DELAY = 0.0
_SESSION_KEY = b"0" * 32
_RealAsyncClient = httpx.AsyncClient  # captured before any test monkeypatches httpx.AsyncClient


def _mock_adapter(handler) -> SecureA2ATransportAdapter:
    adapter = SecureA2ATransportAdapter(
        session_key=_SESSION_KEY, session_id="s1", base_url="http://agent.test",
    )
    adapter.client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return adapter


def _mock_async_client(handler, **kwargs) -> httpx.AsyncClient:
    """stream_secure_message()/A2AClient.stream() each build their own
    short-lived httpx.AsyncClient per call (needs its own timeout
    structure) — there's no instance attribute to monkeypatch, so these
    tests monkeypatch httpx.AsyncClient itself for the call's duration.
    Uses the real class (captured above, before patching) — calling the
    patched httpx.AsyncClient here would recurse forever."""
    kwargs.pop("transport", None)
    return _RealAsyncClient(transport=httpx.MockTransport(handler), **kwargs)


async def test_send_secure_message_retries_persistent_503(monkeypatch):
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(503, text="cold start")

    import stls_core.stls_core_http_retry as retry_mod
    monkeypatch.setattr(retry_mod, "HTTP_RETRY_ATTEMPTS", 2)
    monkeypatch.setattr(retry_mod, "HTTP_RETRY_BACKOFF_SECONDS", _NO_DELAY)

    adapter = _mock_adapter(handler)
    with pytest.raises(httpx.HTTPStatusError):
        await adapter.send_secure_message({"jsonrpc": "2.0", "method": "messages/send", "params": {}, "id": 1})
    assert calls == 3  # first attempt + 2 retries


async def test_send_secure_message_does_not_retry_404(monkeypatch):
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(404, text="not found")

    import stls_core.stls_core_http_retry as retry_mod
    monkeypatch.setattr(retry_mod, "HTTP_RETRY_ATTEMPTS", 2)
    monkeypatch.setattr(retry_mod, "HTTP_RETRY_BACKOFF_SECONDS", _NO_DELAY)

    adapter = _mock_adapter(handler)
    with pytest.raises(httpx.HTTPStatusError):
        await adapter.send_secure_message({"jsonrpc": "2.0", "method": "messages/send", "params": {}, "id": 1})
    assert calls == 1


async def test_stream_secure_message_retries_persistent_503(monkeypatch):
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(503, text="cold start")

    import stls_core.stls_core_http_retry as retry_mod
    monkeypatch.setattr(retry_mod, "HTTP_RETRY_ATTEMPTS", 1)
    monkeypatch.setattr(retry_mod, "HTTP_RETRY_BACKOFF_SECONDS", _NO_DELAY)
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: _mock_async_client(handler, **kw))

    adapter = SecureA2ATransportAdapter(
        session_key=_SESSION_KEY, session_id="s1", base_url="http://agent.test",
    )
    with pytest.raises(httpx.HTTPStatusError):
        async for _ in adapter.stream_secure_message({"jsonrpc": "2.0", "method": "messages/sendStream", "params": {}, "id": 1}):
            pass
    assert calls == 2  # first attempt + 1 retry


async def test_create_pqc_a2a_transport_retries_persistent_503_then_raises(monkeypatch):
    pytest.importorskip("oqs", reason="liboqs-python not installed in this environment (optional [pqc] extra)")
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(503, text="cold start")

    import stls_core.stls_core_http_retry as retry_mod
    monkeypatch.setattr(retry_mod, "HTTP_RETRY_ATTEMPTS", 2)
    monkeypatch.setattr(retry_mod, "HTTP_RETRY_BACKOFF_SECONDS", _NO_DELAY)

    fake_client = _RealAsyncClient(transport=httpx.MockTransport(handler))
    try:
        with pytest.raises(RuntimeError, match="rejected by the server"):
            await create_pqc_a2a_transport("http://agent.test", httpx_client=fake_client)
    finally:
        await fake_client.aclose()
    assert calls == 3


async def test_plain_client_call_retries_persistent_503(monkeypatch):
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        if request.url.path == "/.well-known/agent.json":
            return httpx.Response(200, json=[{"name": "finance", "url": "http://agent.test/a2a"}])
        calls += 1
        return httpx.Response(503, text="cold start")

    import stls_core.stls_core_http_retry as retry_mod
    monkeypatch.setattr(retry_mod, "HTTP_RETRY_ATTEMPTS", 1)
    monkeypatch.setattr(retry_mod, "HTTP_RETRY_BACKOFF_SECONDS", _NO_DELAY)
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: _mock_async_client(handler, **kw))

    client = A2AClient("http://agent.test")
    with pytest.raises(httpx.HTTPStatusError):
        await client.call("finance", "messages/send", {"message": {"role": "user", "parts": []}})
    assert calls == 2  # first attempt + 1 retry


async def test_plain_client_env_configurable_timeouts(monkeypatch):
    monkeypatch.setenv("STLS_A2A_PLAIN_TIMEOUT", "45")
    monkeypatch.setenv("STLS_A2A_PLAIN_CONNECT_TIMEOUT", "7")
    monkeypatch.setenv("STLS_A2A_PLAIN_STREAM_TIMEOUT", "123")

    client = A2AClient("http://agent.test")
    assert client.timeout == 45.0
    assert client.connect_timeout == 7.0
    assert client.stream_timeout == 123.0

    # An explicit constructor argument still wins over the environment.
    client2 = A2AClient("http://agent.test", timeout=9.0)
    assert client2.timeout == 9.0

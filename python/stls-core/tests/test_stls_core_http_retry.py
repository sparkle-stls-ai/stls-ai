"""
test_stls_core_http_retry.py
------------------------------
Regression suite for stls_core_http_retry.py — the shared retry policy
introduced to fix a real production symptom: a client-side STLS
handshake (stls_core_client_handshake.py) failing outright with a 503
when the target was a Cloud Run instance still scaling up from zero,
for every key provider (base/arqit_py/pqc alike, via
establish_session()) and, downstream, stls-a2a's message-send path too.
No real network: httpx.MockTransport simulates connection errors and
status codes.

Covers:
  1. request_with_retry(): succeeds first try, no retry triggered.
  2. request_with_retry(): retries a connect error, then succeeds.
  3. request_with_retry(): retries a 503, then succeeds.
  4. request_with_retry(): does NOT retry a 404 — returns it immediately.
  5. request_with_retry(): attempts exhausted on a persistent 503 →
     returns the last (failed) response, doesn't raise (caller decides).
  6. send_with_retry(): raises HTTPStatusError once attempts are exhausted.
  7. send_with_retry(): raises immediately on a non-retryable status,
     with exactly one attempt made.
  8. attempts=0 disables retrying entirely.
  9. stream_with_retry(): retries a connect error before yielding, then
     streams successfully.
  10. stream_with_retry(): retries a transient 503 before yielding.
  11. stream_with_retry(): a non-retryable status (401) still has its
      body readable by the caller (the hard-won lesson this mirrors).
"""
import httpx
import pytest

from stls_core.stls_core_http_retry import (
    request_with_retry,
    send_with_retry,
    stream_with_retry,
)

# Backoff is always 0 in these tests — the policy is what's under test,
# not asyncio.sleep().
_NO_DELAY = 0.0


def _client(handler) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def test_request_with_retry_succeeds_first_try():
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, json={"ok": True})

    async with _client(handler) as client:
        resp = await request_with_retry(
            lambda: client.get("http://agent.test/x"), attempts=2, backoff=_NO_DELAY,
        )
    assert resp.status_code == 200
    assert calls == 1


async def test_request_with_retry_recovers_from_connect_error():
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls < 3:
            raise httpx.ConnectError("connection refused")
        return httpx.Response(200, json={"ok": True})

    async with _client(handler) as client:
        resp = await request_with_retry(
            lambda: client.get("http://agent.test/x"), attempts=2, backoff=_NO_DELAY,
        )
    assert resp.status_code == 200
    assert calls == 3


async def test_request_with_retry_recovers_from_503():
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls < 2:
            return httpx.Response(503, text="cold start")
        return httpx.Response(200, json={"ok": True})

    async with _client(handler) as client:
        resp = await request_with_retry(
            lambda: client.get("http://agent.test/x"), attempts=2, backoff=_NO_DELAY,
        )
    assert resp.status_code == 200
    assert calls == 2


async def test_request_with_retry_does_not_retry_404():
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(404, text="not found")

    async with _client(handler) as client:
        resp = await request_with_retry(
            lambda: client.get("http://agent.test/x"), attempts=2, backoff=_NO_DELAY,
        )
    assert resp.status_code == 404
    assert calls == 1


async def test_request_with_retry_exhausts_attempts_returns_last_response():
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(503, text="still cold")

    async with _client(handler) as client:
        resp = await request_with_retry(
            lambda: client.get("http://agent.test/x"), attempts=2, backoff=_NO_DELAY,
        )
    assert resp.status_code == 503
    assert calls == 3  # first attempt + 2 retries


async def test_send_with_retry_raises_after_exhausting_attempts():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="still cold")

    async with _client(handler) as client:
        with pytest.raises(httpx.HTTPStatusError) as exc_info:
            await send_with_retry(
                lambda: client.get("http://agent.test/x"), attempts=1, backoff=_NO_DELAY,
            )
    assert exc_info.value.response.status_code == 503


async def test_send_with_retry_raises_immediately_on_non_retryable_status():
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(401, text="unauthorized")

    async with _client(handler) as client:
        with pytest.raises(httpx.HTTPStatusError):
            await send_with_retry(
                lambda: client.get("http://agent.test/x"), attempts=2, backoff=_NO_DELAY,
            )
    assert calls == 1


async def test_zero_attempts_disables_retry():
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(503, text="cold")

    async with _client(handler) as client:
        resp = await request_with_retry(
            lambda: client.get("http://agent.test/x"), attempts=0, backoff=_NO_DELAY,
        )
    assert resp.status_code == 503
    assert calls == 1


async def test_stream_with_retry_recovers_from_connect_error():
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls < 2:
            raise httpx.ConnectError("connection refused")
        return httpx.Response(200, text="data: hello\n\n")

    async with _client(handler) as client:
        async with stream_with_retry(
            client, "GET", "http://agent.test/stream", attempts=2, backoff=_NO_DELAY,
        ) as resp:
            body = await resp.aread()
    assert calls == 2
    assert body == b"data: hello\n\n"


async def test_stream_with_retry_recovers_from_503():
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls < 2:
            return httpx.Response(503, text="cold start")
        return httpx.Response(200, text="data: hello\n\n")

    async with _client(handler) as client:
        async with stream_with_retry(
            client, "GET", "http://agent.test/stream", attempts=2, backoff=_NO_DELAY,
        ) as resp:
            body = await resp.aread()
    assert calls == 2
    assert body == b"data: hello\n\n"


async def test_stream_with_retry_non_retryable_status_body_still_readable():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"code": -32005, "message": "identity challenge"})

    async with _client(handler) as client:
        with pytest.raises(httpx.HTTPStatusError) as exc_info:
            async with stream_with_retry(
                client, "GET", "http://agent.test/stream", attempts=2, backoff=_NO_DELAY,
            ):
                pass  # pragma: no cover — never reached, status raises first

    # The hard-won part: the body must still be readable from the exception's
    # response, not raise httpx.StreamClosed/ResponseNotRead.
    assert exc_info.value.response.json()["code"] == -32005

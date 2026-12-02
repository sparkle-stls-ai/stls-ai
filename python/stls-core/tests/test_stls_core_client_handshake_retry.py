"""
test_stls_core_client_handshake_retry.py
-------------------------------------------
Confirms stls_core_http_retry.py's shared retry policy (see
test_stls_core_http_retry.py for the policy's own unit tests) is
actually wired into perform_client_handshake() and
perform_pqc_client_handshake() — the two HTTP call sites
establish_session() uses for EVERY key provider (base, arqit_py, pqc
alike), hence also reused unmodified by stls-a2a and stls-mcp.

Doesn't re-test the retry/backoff decision logic itself; only that
each call site reaches it: a persistent transient failure (503)
retries HTTP_RETRY_ATTEMPTS+1 times before surfacing
StlsHandshakeFailed, and a non-retryable status (404) gives up after
exactly one call. No real network: httpx.MockTransport throughout.
"""
import httpx
import pytest

from stls_core.stls_core_client_handshake import (
    StlsHandshakeFailed,
    perform_client_handshake,
    perform_pqc_client_handshake,
)

_NO_DELAY = 0.0
_SESSION_KEY = b"0" * 32


def _mock_client(handler) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


async def test_perform_client_handshake_retries_persistent_503(monkeypatch):
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(503, text="cold start")

    import stls_core.stls_core_http_retry as retry_mod
    monkeypatch.setattr(retry_mod, "HTTP_RETRY_ATTEMPTS", 2)
    monkeypatch.setattr(retry_mod, "HTTP_RETRY_BACKOFF_SECONDS", _NO_DELAY)

    async with _mock_client(handler) as client:
        with pytest.raises(StlsHandshakeFailed, match="rejected by server"):
            await perform_client_handshake(
                "http://agent.test", _SESSION_KEY, client_id="test-client", httpx_client=client,
            )
    assert calls == 3  # first attempt + 2 retries


async def test_perform_client_handshake_does_not_retry_404(monkeypatch):
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(404, text="not found")

    import stls_core.stls_core_http_retry as retry_mod
    monkeypatch.setattr(retry_mod, "HTTP_RETRY_ATTEMPTS", 2)
    monkeypatch.setattr(retry_mod, "HTTP_RETRY_BACKOFF_SECONDS", _NO_DELAY)

    async with _mock_client(handler) as client:
        with pytest.raises(StlsHandshakeFailed, match="rejected by server"):
            await perform_client_handshake(
                "http://agent.test", _SESSION_KEY, client_id="test-client", httpx_client=client,
            )
    assert calls == 1


async def test_perform_pqc_client_handshake_retries_persistent_503(monkeypatch):
    pytest.importorskip("oqs", reason="liboqs-python not installed in this environment (optional [pqc] extra)")
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(503, text="cold start")

    import stls_core.stls_core_http_retry as retry_mod
    monkeypatch.setattr(retry_mod, "HTTP_RETRY_ATTEMPTS", 1)
    monkeypatch.setattr(retry_mod, "HTTP_RETRY_BACKOFF_SECONDS", _NO_DELAY)

    async with _mock_client(handler) as client:
        with pytest.raises(StlsHandshakeFailed, match="rejected by server"):
            await perform_pqc_client_handshake("http://agent.test", client_id="test-client", httpx_client=client)
    assert calls == 2  # first attempt + 1 retry

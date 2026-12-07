"""
stls_a2a_secure_remote.py
--------------------------
ENCRYPTED intra-agent delegation: analogous to ContextualRemoteA2aAgent
(stls_a2a_remote.py) but with traffic to the remote sub-agent routed
over /secure-a2a (AES-256-GCM) instead of the plain /a2a endpoint.

Problem solved
~~~~~~~~~~~~~~
ContextualRemoteA2aAgent propagates the user context but leaves the
transport unchanged: RemoteA2aAgent uses a stock httpx.AsyncClient, so it
POSTs in the clear to the sub-agent card's `url` field (plain),
authenticated only via header (e.g. X-API-Key). No application-layer
encryption, no quantum-safe key agreement — even when both caller and
callee are STLS agents.

Solution
~~~~~~~~
STLSHttpxTransport is a custom httpx.AsyncBaseTransport: it intercepts
JSON-RPC requests aimed at an STLS agent's plain endpoint, encrypts them
and reroutes them to /secure-a2a (or /secure-a2a/stream for SSE), then
decrypts the response and returns it in the same shape RemoteA2aAgent
expects from the plain endpoint. The rest of the ADK/a2a-sdk chain knows
nothing about STLS.

ContextualSecureRemoteA2aAgent composes this transport with the context
propagation already present in ContextualRemoteA2aAgent: same
a2a_request_meta_provider, same behavior on session.state, plus the
encrypted traffic.

Session lifecycle
~~~~~~~~~~~~~~~~~
SecureSessionManager performs the PQC handshake (X25519 + ML-KEM-768) on
first use toward a given base_url and caches the resulting adapter. An
asyncio.Lock per base_url prevents duplicate concurrent handshakes when
multiple requests to the same target start in parallel before the first
session is ready.

If the server responds with ERR_SESSION_EXPIRED (-32004, introduced in
v0.1.4 — see SessionExpiredError in stls_a2a_integration.py), the cached
session is invalidated and the handshake is redone EXACTLY ONCE per
request, on the synchronous path. On the streaming path, the retry isn't
safe after the first byte has been emitted (we might have already
forwarded ADK events downstream): a mid-stream session error is
propagated as an "error" event, not silently retried.

Provider
~~~~~~~~
Defaults to PQC (X25519 + ML-KEM-768) for backward compatibility and
because it's the only one of the three (base/arqit_py/pqc) designed for
a client-initiated handshake with no pre-shared state — consistent with
the "an agent contacts another agent it doesn't yet know" use case.

base and arqit_py are also supported, opt-in via provider_name= on
SecureSessionManager/ContextualSecureRemoteA2aAgent (never via the
ambient KEY_PROVIDER_NAME env var alone — that would silently change
behavior for every existing caller that relies on the historical
always-PQC default). For these two there's no HTTP handshake at all:
get_adapter() resolves the session through the generic
KeySessionProviderFactory().get_session_provider(...) +
getSessionKeyIdentifier()/getSessionKeyData() (both declared async def
on the abstract KeySessionProvider, so they're simply awaited here — no
resolve_if_awaitable(), which internally calls asyncio.run() and would
break inside this already-running event loop). base returns a fixed key
instantly; arqit_py waits on real device peering (realm auth plus
bilocation/P2P key agreement in a background thread) and needs a
pre-provisioned device identity for the specific counterpart — the
host/port passed to get_session_provider() are accepted for API
uniformity but not actually used by arqit_py (see
stls_core_providers_arqit_py.py): the peer address comes from that
config file, not from the agent card. By default the config path is
ARQIT_PY_CLIENT_CONFIG (one for the whole process); SecureSessionManager's
arqit_client_configs= constructor argument can override it per base_url,
for a process that talks to several different arqit_py-secured
counterparts through one shared manager.

Dependency on ADK
~~~~~~~~~~~~~~~~~~
Lazy google-adk import, identical to ContextualRemoteA2aAgent: the
module is importable without ADK installed, the explicit ImportError
only arrives at ContextualSecureRemoteA2aAgent's instantiation.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
import os
from typing import TYPE_CHECKING, Any, Awaitable, Callable, Optional, Union
from urllib.parse import urlsplit

import httpx

import uuid as _uuid

from stls_core import resolve_transport

from .stls_a2a_integration import (
    SecureA2ATransportAdapter,
    create_pqc_a2a_transport,
    _now_iso,
)
from .stls_a2a_remote import _DEFAULT_CONTEXT_KEYS, _make_meta_provider

logger = logging.getLogger(__name__)

__all__ = [
    "SecureSessionManager",
    "STLSHttpxTransport",
    "ContextualSecureRemoteA2aAgent",
]

if TYPE_CHECKING:
    pass

# ERR_SESSION_EXPIRED / ERR_IDENTITY_CHALLENGE_REQUIRED error codes
# (stls_a2a_adapters_model.py) — imported by value rather than through
# the public export to avoid a circular import at the package level;
# both are stable constants (-32004, -32005).
_ERR_SESSION_EXPIRED = -32004
_ERR_IDENTITY_CHALLENGE_REQUIRED = -32005

IdentityChallengeHandler = Callable[[str], Union[dict[str, str], Awaitable[dict[str, str]]]]
"""
Signature stls-a2a expects for identity_challenge_handler (issue #15
gap #1): given the server-issued challenge string, returns (sync or
async) the headers to merge into the retried request — typically
stls_identity.IdentityPresenter.on_challenge, passed directly. stls-a2a
never imports stls_identity; this is a duck type, same posture as
identity_verifier on the server side (SecureA2AHTTPMiddleware).
"""


async def _maybe_await(value):
    if inspect.isawaitable(value):
        return await value
    return value


# ── HTTP timeouts ────────────────────────────────────────────────────────────
# httpx's own default is 5s for connect/read/write/pool, which is too short
# when the remote agent runs on a scale-to-zero platform (e.g. Cloud Run with
# min instances = 0): a cold start easily takes longer, the request fails with
# an httpx timeout (empty message) and the a2a-sdk reports it as
# "503 Network communication error". The defaults below can be overridden:
#   - per instance, via the http_timeout= argument of SecureSessionManager /
#     ContextualSecureRemoteA2aAgent (float seconds or httpx.Timeout);
#   - per process, via environment variables:
#       STLS_HTTP_TIMEOUT          read/write/pool timeout, seconds (default 60)
#       STLS_HTTP_CONNECT_TIMEOUT  connect timeout, seconds        (default 15)
_DEFAULT_HTTP_TIMEOUT_S = 60.0
_DEFAULT_HTTP_CONNECT_TIMEOUT_S = 15.0


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = float(raw)
        if value <= 0:
            raise ValueError("must be > 0")
        return value
    except ValueError:
        logger.warning(
            "Invalid %s=%r (expected a positive number of seconds) — using %s",
            name, raw, default,
        )
        return default


def _resolve_http_timeout(
    value: Union[httpx.Timeout, float, int, None] = None,
) -> httpx.Timeout:
    """
    Builds the httpx.Timeout used by the internally created clients.

    value:
        httpx.Timeout  → used as is
        float / int    → read/write/pool = value; connect = min(value, env/default connect)
        None           → STLS_HTTP_TIMEOUT / STLS_HTTP_CONNECT_TIMEOUT, else 60s / 15s
    """
    if isinstance(value, httpx.Timeout):
        return value
    connect = _env_float("STLS_HTTP_CONNECT_TIMEOUT", _DEFAULT_HTTP_CONNECT_TIMEOUT_S)
    if value is None:
        total = _env_float("STLS_HTTP_TIMEOUT", _DEFAULT_HTTP_TIMEOUT_S)
    else:
        total = float(value)
    return httpx.Timeout(total, connect=min(connect, total))

# Methods expected to arrive via SSE from the ADK/a2a-sdk caller.
# Intentional copy (not imported) from SSE_STREAM_METHODS in
# stls_a2a_integration.py: here it's only used to recognize "streaming"
# intent when the Accept header isn't already text/event-stream.
_SSE_METHOD_HINTS = frozenset({
    "messages/sendStream",
    "message/sendStream",
    "message/stream",
    "tasks/subscribe",
    "task/subscribe",
})


def _base_url_of(url: str) -> str:
    """
    Derives the base_url to pass to SecureA2ATransportAdapter /
    create_pqc_a2a_transport, which then appends "/secure-a2a" to it (and
    "/secure-a2a/stream" for streaming) — see SecureA2ATransportAdapter
    .__init__ in stls_a2a_integration.py.

    HISTORICAL BUG (fixed): the first version returned only
    scheme://netloc, discarding any agent prefix (e.g. "/agents/agent-b").
    Against a multi-agent server mounted with a path like
    "/agents/agent-b/secure-a2a" (standard convention of
    create_secure_a2a_endpoint — see server_context_test.py), this
    produced a truncated base_url and thus a wrong secure_url
    ("http://host/secure-a2a" instead of
    "http://host/agents/agent-b/secure-a2a") → 404 on the first encrypted
    intra-agent call, silent because it didn't raise a recognizable
    exception on the ADK side.

    Fix: RemoteA2aAgent POSTs to the plain endpoint resolved from
    card.url, which by STLS convention is <base><prefix>/a2a (or
    <base><prefix>-plain if the original path didn't contain "secure-").
    We remove ONLY the final suffix of the plain path, preserving the
    rest — including any multi-agent prefix — so that
    SecureA2ATransportAdapter rebuilds the correct encrypted endpoint.

    NOTE: this value (with prefix) is the right one for the DATA
    endpoints (/secure-a2a, /secure-a2a/stream), but NOT for the PQC
    handshake — see _root_of() below and
    SecureSessionManager.get_adapter().
    """
    parts = urlsplit(url)
    path = parts.path
    for suffix in ("/a2a/stream", "/a2a", "-plain/stream", "-plain"):
        if path.endswith(suffix):
            path = path[: -len(suffix)]
            break
    return f"{parts.scheme}://{parts.netloc}{path}"


def _root_of(url: str) -> str:
    """
    scheme://netloc, WITHOUT any path — the PQC handshake endpoint
    (/stls/pqc/handshake) is registered only once per FastAPI app at the
    root level by create_secure_a2a_endpoint (HANDSHAKE_PQC_PATH is a
    fixed path, not prefixed per-agent), regardless of where the specific
    agent's "path" is mounted. _base_url_of(), which preserves the
    prefix, is correct for /secure-a2a but wrong for the handshake: using
    it there produces a 404 on /agents/<name>/stls/pqc/handshake, which
    doesn't exist — the handshake lives only at /stls/pqc/handshake at
    the root.
    """
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


class SecureSessionManager:
    """
    Cache of encrypted STLS sessions by base_url, with a lazy handshake
    on first use (provider-dependent — see get_adapter()).

    A single instance should be shared across all agents/sub-agents of a
    process that talk to the same targets — avoids one handshake per
    sub-agent toward the same server if several root agents contact it.

    Args:
        client_id:      identifier for server-side audit (PQCHandshakeRequest)
                         and for the generic KeySessionProvider path.
        httpx_client:    optional httpx client reused for PQC handshakes
                         (not for application traffic, which goes through
                         the encrypted adapters; irrelevant for base/arqit_py,
                         which don't do an HTTP handshake). If None, creates
                         an internal one.
        handshake_path:  path of the PQC handshake endpoint (pqc only).
        provider_name:   "pqc" (default, preserves prior behavior exactly),
                         "base", or "arqit_py". Deliberately a constructor
                         argument, never read from KEY_PROVIDER_NAME by
                         default — this class ignored that env var
                         entirely before this option existed, and
                         defaulting to it now would silently change
                         behavior for existing callers whose environment
                         happens to set it for unrelated reasons (e.g.
                         their own server-side secure-a2a endpoint).
        arqit_client_configs: optional static {base_url: config_path} map,
                         used only when provider_name="arqit_py". Lets one
                         process hold distinct Arqit device configs for
                         different remote counterparts — each entry is
                         passed as options["config_path"] to
                         KeyProviderArqitPy.create_provider_client(),
                         overriding ARQIT_PY_CLIENT_CONFIG for that
                         base_url only. A base_url with no entry here (or
                         this argument left as None) falls back to
                         ARQIT_PY_CLIENT_CONFIG exactly as before this
                         option existed — no behavior change for existing
                         callers. Resolved entirely client-side; never
                         derived from the remote agent's card (see
                         "Current Limitations and Notes" in README.md for
                         why that direction was rejected).
        http_timeout:    timeout of the internal httpx client used for PQC
                         handshakes (ignored if httpx_client is given): a
                         float (seconds) or an httpx.Timeout. If None, uses
                         STLS_HTTP_TIMEOUT / STLS_HTTP_CONNECT_TIMEOUT from
                         the environment, else 60s / 15s connect. Raise it
                         for targets that scale to zero (cold starts).
    """

    def __init__(
        self,
        *,
        client_id: str = "stls-secure-remote-agent",
        httpx_client: Optional[httpx.AsyncClient] = None,
        handshake_path: str = "/stls/pqc/handshake",
        provider_name: str = "pqc",
        arqit_client_configs: Optional[dict[str, str]] = None,
        http_timeout: Union[httpx.Timeout, float, int, None] = None,
    ) -> None:
        self.client_id = client_id
        self._handshake_path = handshake_path
        self._provider_name = provider_name.strip().lower()
        # Generic cache/lock resolution lives in stls-core's
        # resolve_transport() (shared internal resolver with stls-mcp's
        # own multi-session manager) — this class only adds the
        # A2A-specific part (building/caching SecureA2ATransportAdapter
        # below) and its own {base_url: config_path} map.
        self._arqit_client_configs = arqit_client_configs or {}
        self._owns_http = httpx_client is None
        self._http = httpx_client or httpx.AsyncClient(
            timeout=_resolve_http_timeout(http_timeout)
        )
        self._sessions: dict[str, SecureA2ATransportAdapter] = {}
        self._locks: dict[str, asyncio.Lock] = {}

    def _lock_for(self, base_url: str) -> asyncio.Lock:
        lock = self._locks.get(base_url)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[base_url] = lock
        return lock

    async def get_adapter(self, base_url: str) -> SecureA2ATransportAdapter:
        """
        Returns the encrypted adapter for base_url (with its agent prefix,
        if any, e.g. "http://host/agents/agent-b"), resolving the session
        lazily if absent. How it's resolved depends on provider_name —
        see _handshake_pqc() and _resolve_via_key_session_provider().
        """
        adapter = self._sessions.get(base_url)
        if adapter is not None:
            return adapter

        async with self._lock_for(base_url):
            # Re-check after acquiring the lock: another coroutine
            # may have already completed the handshake in the meantime.
            adapter = self._sessions.get(base_url)
            if adapter is not None:
                return adapter

            if self._provider_name == "pqc":
                adapter = await self._handshake_pqc(base_url)
            else:
                adapter = await self._resolve_via_key_session_provider(base_url)

            self._sessions[base_url] = adapter
            return adapter

    async def _handshake_pqc(self, base_url: str) -> SecureA2ATransportAdapter:
        """
        PQC path (original behavior, unchanged): KEM handshake against the
        host's ROOT (_root_of), because /stls/pqc/handshake is a global
        per-app endpoint, not prefixed per-agent — see _root_of(). If
        base_url has a prefix (multi-agent case), the adapter's data URLs
        (_secure_url/_stream_url) are rebuilt on the requested base_url
        AFTER the handshake: session_key/session_id/transport remain the
        negotiated ones, the crypto session doesn't depend on the HTTP
        path the messages travel over.
        """
        handshake_base = _root_of(base_url)
        logger.info(
            "SecureSessionManager: PQC handshake toward %s (data on %s)",
            handshake_base, base_url,
        )
        adapter = await create_pqc_a2a_transport(
            handshake_base,
            client_id=self.client_id,
            handshake_path=self._handshake_path,
            httpx_client=self._http,
        )

        if base_url != handshake_base:
            # Data endpoint under a prefix (e.g. /agents/agent-b) —
            # rewrites ONLY the adapter's HTTP routing, not the
            # crypto session already negotiated against the host.
            adapter.base_url = base_url.rstrip("/")
            _b = adapter.base_url
            adapter._secure_url = _b if _b.endswith("/secure-a2a") else f"{_b}/secure-a2a"
            adapter._stream_url = (
                f"{_b}/stream" if _b.endswith("/secure-a2a") else f"{_b}/secure-a2a/stream"
            )

        return adapter

    async def _resolve_via_key_session_provider(self, base_url: str) -> SecureA2ATransportAdapter:
        """
        base / arqit_py path: no HTTP handshake. The session key comes
        from the generic KeySessionProvider instead — base returns a
        fixed key instantly, arqit_py waits on real device peering
        (ARQIT_PY_CLIENT_CONFIG, realm auth, background thread).

        getSessionKeyIdentifier()/getSessionKeyData() are declared
        `async def` on the abstract KeySessionProvider (both base and
        arqit_py implement them as real coroutines), so they're awaited
        directly here — NOT via KeySessionProviderFactory.resolve_if_awaitable(),
        which calls asyncio.run() internally and would raise "cannot be
        called from a running event loop" inside this already-async method
        (get_adapter() is always invoked from within the caller's event
        loop, e.g. STLSHttpxTransport.handle_async_request()).

        host/port are accepted by get_session_provider() for API
        uniformity but, per provider, may not affect where the session
        actually comes from (arqit_py's peer address is in its config
        file, not derived from base_url) — see the module docstring.

        For arqit_py, self._arqit_client_configs[base_url] overrides
        ARQIT_PY_CLIENT_CONFIG for this session only when that base_url
        has an entry; absent an entry (or for any other provider), it
        falls back to the env var as before.

        Uses stls_core.resolve_transport() (not establish_session()):
        this path has no HTTP handshake at all, so establish_session()
        — which always does one — doesn't fit. resolve_transport() gives
        the same resolve+lock guarantees without ever handing the raw
        key back to this method (issue #5, "Restrict stls-core's public
        API surface").
        """
        host = os.getenv("KEY_SESSION_HOST", "localhost")
        port = int(os.getenv("KEY_SESSION_PORT", "8081"))
        logger.info(
            "SecureSessionManager: resolving %s session for %s (KeySessionProvider host=%s port=%s)",
            self._provider_name, base_url, host, port,
        )
        kid, transport = await resolve_transport(
            self._provider_name, base_url, host=host, port=port,
            config_path=self._arqit_client_configs.get(base_url),
        )

        return SecureA2ATransportAdapter.from_transport(
            transport,
            session_id=kid,
            base_url=base_url,
        )

    def invalidate(self, base_url: str) -> None:
        """Removes the cached session: the next get_adapter() re-handshakes."""
        self._sessions.pop(base_url, None)
        logger.info("SecureSessionManager: session invalidated for %s", base_url)

    async def aclose(self) -> None:
        """Closes the internal httpx client, if owned by this instance."""
        if self._owns_http:
            await self._http.aclose()


class _AsyncBytesStream(httpx.AsyncByteStream):
    """
    Adapts an async generator of bytes to the AsyncByteStream protocol
    required by httpx.Response(stream=...). httpx explicitly checks
    isinstance(response.stream, AsyncByteStream) — duck typing isn't
    enough, it must actually inherit from the public base class.
    """

    def __init__(self, agen):
        self._agen = agen

    def __aiter__(self):
        return self._agen

    async def aclose(self) -> None:
        aclose = getattr(self._agen, "aclose", None)
        if aclose is not None:
            await aclose()


class STLSHttpxTransport(httpx.AsyncBaseTransport):
    """
    httpx.AsyncBaseTransport that transparently encrypts JSON-RPC requests
    aimed at an STLS agent, without the caller (RemoteA2aAgent /
    a2a-sdk) needing to know anything about the STLS protocol.

    Passthrough for anything that isn't an application-layer JSON-RPC
    POST (discovery /.well-known/*, other HTTP methods, non-JSON body):
    those requests go to the real underlying httpx transport, unchanged.

    Retry-once on ERR_SESSION_EXPIRED (-32004) on BOTH paths, but with
    different scope:
      - synchronous path: no byte has yet been returned to the caller
        when the error arrives → retry is always safe.
      - SSE path: the retry happens ONLY if the error is the very first
        event of the generator (done via "priming": we consume the first
        event BEFORE returning the httpx.Response, so no byte has yet
        gone out to the ADK). If the session expires later in the
        stream, after real events have already been forwarded
        downstream, the retry does NOT happen: the error becomes a
        spec-compliant "error" event, never a silent retry that could
        duplicate side effects already triggered by the caller on
        events already received.

    Typical usage (drop-in where httpx_client=... is currently passed to
    RemoteA2aAgent / ContextualRemoteA2aAgent):

        session_manager = SecureSessionManager(client_id="agent_a")
        transport = STLSHttpxTransport(session_manager, extra_headers={"X-API-Key": API_KEY_B})
        httpx_client = httpx.AsyncClient(transport=transport)
    """

    def __init__(
        self,
        session_manager: SecureSessionManager,
        *,
        extra_headers: Optional[dict[str, str]] = None,
        inner_transport: Optional[httpx.AsyncBaseTransport] = None,
        identity_challenge_handler: Optional[IdentityChallengeHandler] = None,
    ) -> None:
        self._sessions = session_manager
        self._extra_headers = dict(extra_headers or {})
        # Real transport for the passthrough (discovery, non-JSON-RPC requests).
        self._inner = inner_transport or httpx.AsyncHTTPTransport()
        # Optional, off by default (issue #15 gap #1) — see
        # IdentityChallengeHandler's own docstring. None here means every
        # ERR_IDENTITY_CHALLENGE_REQUIRED simply propagates as a normal
        # httpx.HTTPStatusError, same as before this hook existed.
        self._identity_challenge_handler = identity_challenge_handler

    async def aclose(self) -> None:
        await self._inner.aclose()

    # ── httpx entry point ───────────────────────────────────────────────────

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.method != "POST" or ".well-known" in request.url.path:
            return await self._inner.handle_async_request(request)

        body = await request.aread()
        try:
            payload = json.loads(body)
        except Exception:
            # Not JSON-RPC (or not JSON at all) — unchanged passthrough.
            return await self._inner.handle_async_request(request)

        if not isinstance(payload, dict) or "jsonrpc" not in payload:
            return await self._inner.handle_async_request(request)

        base_url = _base_url_of(str(request.url))
        accept = request.headers.get("accept", "")
        is_stream = (
            "text/event-stream" in accept
            or payload.get("method") in _SSE_METHOD_HINTS
        )

        forward_headers = {
            k: v for k, v in request.headers.items()
            if k.lower() not in ("host", "content-length", "content-type", "accept",
                                  "connection", "transfer-encoding")
        }
        forward_headers.update(self._extra_headers)

        if is_stream:
            return await self._handle_stream(request, base_url, payload, forward_headers)
        return await self._handle_sync(request, base_url, payload, forward_headers)

    # ── Synchronous path (messages/send, tasks/get, tasks/cancel, ...) ─────────

    async def _handle_sync(
        self,
        request: httpx.Request,
        base_url: str,
        payload: dict,
        headers: dict,
        *,
        _retried: bool = False,
        _identity_retried: bool = False,
    ) -> httpx.Response:
        adapter = await self._sessions.get_adapter(base_url)
        try:
            result = await adapter.send_secure_message(payload, extra_headers=headers)
        except httpx.HTTPStatusError as exc:
            if (
                exc.response.status_code == 401
                and not _retried
                and looks_like_session_expired(exc.response)
            ):
                logger.info(
                    "STLSHttpxTransport: session expired toward %s, re-handshaking and retrying", base_url
                )
                self._sessions.invalidate(base_url)
                # _identity_retried resets to False, not carried forward:
                # the NEW session born from this re-handshake has never
                # presented an identity, regardless of whether the OLD
                # (now-defunct) session already used its one identity
                # retry earlier in this same call chain. Carrying the
                # old value forward made a session that needed BOTH an
                # identity retry and a session-expiry retry (in that
                # order) permanently unable to get the identity retry it
                # still needed on the new session — the 401 then
                # propagated all the way to the caller instead of being
                # retried transparently.
                return await self._handle_sync(
                    request, base_url, payload, headers,
                    _retried=True, _identity_retried=False,
                )

            if (
                exc.response.status_code == 401
                and not _identity_retried
                and self._identity_challenge_handler is not None
            ):
                challenge = await identity_challenge_from_response(exc.response)
                if challenge is not None:
                    logger.info(
                        "STLSHttpxTransport: identity presentation required toward %s, "
                        "signing and retrying", base_url,
                    )
                    identity_headers = await _maybe_await(self._identity_challenge_handler(challenge))
                    return await self._handle_sync(
                        request, base_url, payload, {**headers, **identity_headers},
                        _retried=_retried, _identity_retried=True,
                    )
            raise

        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=json.dumps(result).encode("utf-8"),
            request=request,
        )

    # ── SSE path (messages/sendStream, tasks/subscribe) ─────────────────────

    async def _open_stream(
        self,
        base_url: str,
        payload: dict,
        headers: dict,
        *,
        _retried: bool = False,
        _identity_retried: bool = False,
    ):
        """
        Opens the stream toward the adapter and "primes" it (consumes) its
        very first event BEFORE any byte is returned to the httpx caller.

        This is what makes the retry safe: if the first event is
        {"event": "error", "code": ERR_SESSION_EXPIRED} we know the
        server hasn't emitted anything yet that could have reached the
        ADK (we're still inside handle_async_request, the httpx.Response
        doesn't exist yet) — so we invalidate the session and reopen the
        stream from scratch, exactly once.

        If the error appears later (second event onward), the caller of
        _open_stream (_handle_stream) receives it as a normal first
        element of the remaining sequence and propagates it as an
        "error" event — no retry at that point.

        ERR_IDENTITY_CHALLENGE_REQUIRED (issue #15 gap #1) takes a
        DIFFERENT shape here than ERR_SESSION_EXPIRED: the identity
        check (SecureA2AHTTPMiddleware._check_identity_async()) runs
        BEFORE the streaming response is ever opened, so it's a plain
        top-level HTTP 401 — stream_secure_message()'s
        resp.raise_for_status() raises httpx.HTTPStatusError straight
        out of this agen.__anext__() call, it never reaches the
        "yield {event: error}" branch SessionExpiredError does deeper
        in request processing (after the 200 SSE response already
        committed). Caught as an exception here, not as a chunk shape.

        Returns:
            (first_chunk, agen) — first_chunk is None if the stream is
            empty (no event, immediate StopAsyncIteration); agen is the
            async generator from which to keep consuming subsequent
            events (the first one has already been consumed into
            first_chunk).
        """
        adapter = await self._sessions.get_adapter(base_url)
        agen = adapter.stream_secure_message(payload, extra_headers=headers)

        try:
            first_chunk = await agen.__anext__()
        except StopAsyncIteration:
            return None, agen
        except httpx.HTTPStatusError as exc:
            if (
                exc.response.status_code == 401
                and not _identity_retried
                and self._identity_challenge_handler is not None
            ):
                challenge = await identity_challenge_from_response(exc.response)
                if challenge is not None:
                    logger.info(
                        "STLSHttpxTransport: identity presentation required toward %s "
                        "(streaming, no byte emitted yet) — signing and retrying", base_url,
                    )
                    identity_headers = await _maybe_await(self._identity_challenge_handler(challenge))
                    return await self._open_stream(
                        base_url, payload, {**headers, **identity_headers},
                        _retried=_retried, _identity_retried=True,
                    )
            raise

        if (
            not _retried
            and first_chunk.get("event") == "error"
            and first_chunk.get("code") == _ERR_SESSION_EXPIRED
        ):
            logger.info(
                "STLSHttpxTransport: session expired toward %s (first SSE event, "
                "no byte emitted yet) — re-handshaking and retrying", base_url,
            )
            self._sessions.invalidate(base_url)
            aclose = getattr(agen, "aclose", None)
            if aclose is not None:
                await aclose()
            # Same reset as _handle_sync's own session-expiry branch —
            # see that one's comment for why _identity_retried must NOT
            # be carried forward across a session re-handshake.
            return await self._open_stream(
                base_url, payload, headers,
                _retried=True, _identity_retried=False,
            )

        return first_chunk, agen

    async def _handle_stream(
        self,
        request: httpx.Request,
        base_url: str,
        payload: dict,
        headers: dict,
    ) -> httpx.Response:
        rpc_id = payload.get("id")

        # Priming: opens the stream and consumes the first event (with an
        # optional retry-once on session expiry) BEFORE building the
        # Response — if this raises, the exception propagates directly
        # to the httpx caller as a normal transport error, no partial
        # Response is ever returned.
        first_chunk, agen = await self._open_stream(base_url, payload, headers)

        def _render(chunk: dict) -> bytes:
            event = chunk["event"]
            if event == "TaskArtifactUpdateEvent":
                return _sse_line("TaskArtifactUpdateEvent", {
                    "kind": "artifact-update",
                    "taskId": chunk["taskId"],
                    "contextId": chunk["contextId"],
                    "artifact": {
                        "artifactId": str(_uuid.uuid4()),
                        "parts": chunk["parts"],
                    },
                    "append": chunk.get("append", True),
                    "lastChunk": chunk.get("last_chunk", False),
                }, rpc_id)
            if event == "TaskStatusUpdateEvent":
                return _sse_line("TaskStatusUpdateEvent", {
                    "kind": "status-update",
                    "taskId": chunk["taskId"],
                    "contextId": chunk["contextId"],
                    "status": {"state": chunk["status"]},
                    "final": chunk.get("final", False),
                    "timestamp": _now_iso(),
                }, rpc_id)
            # event == "error" (already retried once if it was session-expired,
            # or a different/later error — in both cases there's no
            # further retry past this point).
            return _sse_line("error", {"code": chunk["code"], "message": chunk["message"]}, rpc_id)

        async def _sse_body():
            try:
                if first_chunk is not None:
                    yield _render(first_chunk)
                    if first_chunk.get("event") == "error":
                        return
                async for chunk in agen:
                    yield _render(chunk)
                    if chunk.get("event") == "error":
                        # Session expired (or other error) arrived mid-
                        # stream: we invalidate for the caller's NEXT
                        # attempt, but there's no retry here — bytes
                        # already emitted.
                        if chunk.get("code") == _ERR_SESSION_EXPIRED:
                            self._sessions.invalidate(base_url)
                        return
            except Exception as exc:
                logger.exception("STLSHttpxTransport: error during stream toward %s", base_url)
                yield _sse_line("error", {"code": -32603, "message": str(exc)}, rpc_id)

        return httpx.Response(
            200,
            headers={
                "content-type": "text/event-stream",
                "cache-control": "no-cache",
            },
            stream=_AsyncBytesStream(_sse_body()),
            request=request,
        )


def _sse_line(event_type: str, payload: dict, rpc_id: Any) -> bytes:
    """
    Rebuilds an SSE line in the same format as the plain /a2a/stream
    endpoint (JSON-RPC 2.0 envelope), so a2a-sdk/ADK — which expect to
    parse exactly that format — see no difference from a genuinely plain
    call.
    """
    envelope = {"jsonrpc": "2.0", "id": rpc_id, "result": payload} if event_type != "error" \
        else {"jsonrpc": "2.0", "id": rpc_id, "error": payload}
    data = json.dumps(envelope)
    return f"event: {event_type}\ndata: {data}\n\n".encode("utf-8")


def looks_like_session_expired(response: httpx.Response) -> bool:
    """
    Recognizes a 401 response as ERR_SESSION_EXPIRED (-32004) rather than
    an authentication 401 (invalid API key) — only the former justifies
    an automatic retry after re-handshake.

    Public (exported from the package root) for the same reason
    identity_challenge_from_response() is: STLSHttpxTransport isn't the
    only caller that needs this 401 recognized — any client built
    directly on SecureA2ATransportAdapter (which, like the identity
    retry, has no session-expiry retry logic of its own) needs the same
    recognition to implement that retry itself — see
    samples/client/sofia-client-secure/python/secure_transport.py.
    """
    try:
        body = response.json()
    except Exception:
        return False
    error = body.get("error") if isinstance(body, dict) else None
    return isinstance(error, dict) and error.get("code") == _ERR_SESSION_EXPIRED


async def identity_challenge_from_response(response: httpx.Response) -> Optional[str]:
    """
    Recognizes a 401 response as ERR_IDENTITY_CHALLENGE_REQUIRED (-32005)
    and extracts the challenge to sign over — distinct from
    ERR_SESSION_EXPIRED's own 401 (that one justifies a re-handshake;
    this one justifies calling identity_challenge_handler and retrying
    with a signed VerifiablePresentation header instead).

    Public (exported from the package root) since STLSHttpxTransport
    isn't the only caller needing this: any client built directly on
    SecureA2ATransportAdapter (which has no identity-retry logic of its
    own) needs the exact same 401 recognition to implement that retry
    itself — see samples/client/sofia-client-secure/python/secure_transport.py.

    Async (was sync) — a response reached via httpx's streaming
    `client.stream()` (as `_open_stream()` below uses, and as
    SecureA2ATransportAdapter.stream_secure_message() uses internally)
    has NOT had its body read yet when raise_for_status() fires on it;
    calling .json() on it directly raises httpx.ResponseNotRead, caught
    by the bare `except Exception` below and silently treated as "not
    a challenge" — which made this function ALWAYS return None for
    every streaming caller, the identity retry never firing, until a
    real (non-mocked) server exercised this path for the first time
    and surfaced it. response.aread() is always safe to call, whether
    or not the body was already read (confirmed empirically: it
    returns the cached content on an already-consumed response, same
    as for a real unread streaming one).

    Returns the challenge string, or None if this isn't that error.
    """
    try:
        await response.aread()
        body = response.json()
    except Exception:
        return None
    error = body.get("error") if isinstance(body, dict) else None
    if isinstance(error, dict) and error.get("code") == _ERR_IDENTITY_CHALLENGE_REQUIRED:
        return error.get("challenge")
    return None


class ContextualSecureRemoteA2aAgent:
    """
    Drop-in replacement for RemoteA2aAgent with:
      1. user context propagation (identical to ContextualRemoteA2aAgent)
      2. AES-256-GCM encrypted traffic over /secure-a2a via a lazy PQC
         handshake (identical in effect to calling stream_secure_message/
         send_secure_message by hand, but transparent to the ADK)

    Args:
        name, agent_card:  identical to RemoteA2aAgent.
        context_keys:      keys propagated from session.state (default:
                            ["user_id", "profile"], same as ContextualRemoteA2aAgent).
        session_manager:    SecureSessionManager to reuse across several
                            agents (recommended to share one per process).
                            If None, creates a dedicated one for this
                            instance, using provider_name (see below).
        provider_name:      "pqc" (default, backward-compatible — omit
                            this argument and nothing changes), "base", or
                            "arqit_py". Only used when session_manager is
                            None; passing both together raises, since the
                            manager's own provider would silently win and
                            that's more likely a caller mistake than
                            intent. To pick a provider for a shared
                            manager, set it on the SecureSessionManager
                            you construct and pass that in instead.
        extra_headers:      application headers (e.g. X-API-Key) injected
                            into every encrypted request, both sync and SSE.
        identity_challenge_handler: optional (issue #15 gap #1) — see
                            STLSHttpxTransport's IdentityChallengeHandler
                            docstring. None (default) = disabled, no
                            behavior change.
        http_timeout:       timeout of the internal httpx client used for
                            agent-card resolution and the encrypted A2A
                            traffic, and of the handshake client of the
                            dedicated SecureSessionManager (when
                            session_manager is None): float (seconds) or
                            httpx.Timeout. If None, uses STLS_HTTP_TIMEOUT /
                            STLS_HTTP_CONNECT_TIMEOUT from the environment,
                            else 60s / 15s connect (httpx's own default of
                            5s is too short for scale-to-zero targets).
                            If you pass your own session_manager, its
                            handshake timeout is set on that manager.
        **kwargs:           other RemoteA2aAgent parameters (description,
                            etc.; note that RemoteA2aAgent's own timeout=
                            has no effect on the HTTP client built here,
                            use http_timeout= instead) — do NOT pass httpx_client:
                            this class builds it internally with the
                            STLSHttpxTransport injected.

    Raises:
        ImportError: if google-adk isn't installed (only at instantiation).
        TypeError:   if httpx_client is passed explicitly (it would be
                     silently overwritten: better to fail immediately
                     than give a false sense of control over the
                     transport), or if both session_manager and
                     provider_name are passed together.
    """

    def __new__(
        cls,
        name: str,
        agent_card: Any,
        *,
        context_keys: Optional[list[str]] = None,
        session_manager: Optional[SecureSessionManager] = None,
        provider_name: Optional[str] = None,
        extra_headers: Optional[dict[str, str]] = None,
        identity_challenge_handler: Optional[IdentityChallengeHandler] = None,
        http_timeout: Union[httpx.Timeout, float, int, None] = None,
        **kwargs: Any,
    ) -> Any:
        if "httpx_client" in kwargs:
            raise TypeError(
                "ContextualSecureRemoteA2aAgent builds its own httpx_client "
                "with STLSHttpxTransport injected — passing httpx_client "
                "explicitly would silently overwrite it. Use "
                "extra_headers= for application headers (e.g. X-API-Key) "
                "and session_manager= to share encrypted sessions across "
                "multiple agents."
            )
        if session_manager is not None and provider_name is not None:
            raise TypeError(
                "Pass either session_manager= (which already has its own "
                "provider_name) or provider_name= (to build a dedicated "
                "manager for this agent), not both — set provider_name on "
                "the SecureSessionManager you construct if you need a "
                "shared manager with a non-default provider."
            )

        try:
            from google.adk.agents.remote_a2a_agent import RemoteA2aAgent
        except ImportError as exc:
            raise ImportError(
                "ContextualSecureRemoteA2aAgent requires google-adk. "
                "Install it with: pip install stls_a2a[google-adk] "
                "or: pip install 'google-adk[a2a]>=1.28.1,<2.0.0'"
            ) from exc

        _keys = context_keys if context_keys is not None else _DEFAULT_CONTEXT_KEYS
        _stls_provider = _make_meta_provider(_keys)

        existing_provider = kwargs.pop("a2a_request_meta_provider", None)
        if existing_provider is not None:
            def _merged_provider(ctx: Any, msg: Any) -> dict[str, Any] | None:
                stls_meta = _stls_provider(ctx, msg) or {}
                custom_meta = existing_provider(ctx, msg) or {}
                merged = {**stls_meta, **custom_meta}
                return merged if merged else None
            final_provider = _merged_provider
        else:
            final_provider = _stls_provider

        _timeout = _resolve_http_timeout(http_timeout)
        _manager = session_manager or SecureSessionManager(
            client_id=name, provider_name=provider_name or "pqc",
            http_timeout=_timeout,
        )
        _transport = STLSHttpxTransport(
            _manager, extra_headers=extra_headers,
            identity_challenge_handler=identity_challenge_handler,
        )
        _httpx_client = httpx.AsyncClient(transport=_transport, timeout=_timeout)

        instance = RemoteA2aAgent(
            name=name,
            agent_card=agent_card,
            a2a_request_meta_provider=final_provider,
            httpx_client=_httpx_client,
            **kwargs,
        )

        # Useful references for external introspection/cleanup (not used by
        # RemoteA2aAgent): lets whoever created the agent close the
        # SecureSessionManager or invalidate sessions without rebuilding them.
        instance._stls_session_manager = _manager   # type: ignore[attr-defined]
        instance._stls_transport = _transport         # type: ignore[attr-defined]

        logger.debug(
            "ContextualSecureRemoteA2aAgent '%s' initialized — "
            "context propagation: %s, transport: encrypted STLS (provider=%s)",
            name, _keys, _manager._provider_name,
        )

        return instance
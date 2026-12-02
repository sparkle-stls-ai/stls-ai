"""
STLS Core HTTP Retry
Shared retry policy for stls-core's own httpx-based HTTP calls — today,
perform_client_handshake()/perform_pqc_client_handshake()
(stls_core_client_handshake.py), used by establish_session() for all
three key providers (base, arqit_py, pqc) and reused as-is by
stls-a2a's SecureA2ATransportAdapter/A2AClient and by stls-mcp.

Scoped deliberately narrow: retries only a transient *infrastructure*
failure — a connection error, or an HTTP 502/503/504 — the signature of
a target that is still starting up (e.g. a Cloud Run instance scaling
up from zero). Never retries a 4xx (the request itself is wrong/
unauthorized, retrying won't help) or any other 5xx (a real
application error, not a "come back in a second" one).

Does NOT cover arqit_py's own device authentication/peering — that
goes through the vendored Arqit SDK's synchronous `requests` calls
(uk/arqit/device/common/http_client.py), a closed-source dependency
with its own fixed 15s timeout and no retry of its own; see this
package's README ("Logging and Troubleshooting") for that known,
separate limitation.
"""
import asyncio
import logging
import os
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, Awaitable, Callable, Optional

import httpx

logger = logging.getLogger(__name__)

_RETRYABLE_STATUS_CODES = frozenset({502, 503, 504})


def _env_positive_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw)
        if value < 0:
            raise ValueError("must be >= 0")
        return value
    except ValueError:
        logger.warning(
            "Invalid %s=%r (expected a non-negative integer) — using %s",
            name, raw, default,
        )
        return default


def _env_positive_float(name: str, default: float) -> float:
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


# ── Retry policy, both configurable from the environment ────────────────────
#   STLS_HTTP_RETRY_ATTEMPTS         extra attempts after the first one
#                                    (0 disables retrying entirely). Default 2.
#   STLS_HTTP_RETRY_BACKOFF_SECONDS  linear backoff unit: the Nth retry waits
#                                    N * this many seconds. Default 1.0.
HTTP_RETRY_ATTEMPTS: int = _env_positive_int("STLS_HTTP_RETRY_ATTEMPTS", 2)
HTTP_RETRY_BACKOFF_SECONDS: float = _env_positive_float("STLS_HTTP_RETRY_BACKOFF_SECONDS", 1.0)


async def request_with_retry(
    send_fn: Callable[[], Awaitable[httpx.Response]],
    *,
    operation: str = "request",
    attempts: Optional[int] = None,
    backoff: Optional[float] = None,
) -> httpx.Response:
    """
    Calls send_fn() — one full HTTP attempt, e.g. `lambda: client.post(...)`
    — and retries it on a transient failure (connection error or a
    502/503/504 response).

    Returns the final httpx.Response as-is, whatever its status —
    never calls raise_for_status() itself, so a caller that needs to
    branch on a specific status (e.g. 401) keeps full control. Use
    send_with_retry() below when the caller just wants a 2xx or an
    exception.
    """
    attempts = HTTP_RETRY_ATTEMPTS if attempts is None else attempts
    backoff = HTTP_RETRY_BACKOFF_SECONDS if backoff is None else backoff
    last_exc: Optional[Exception] = None

    for attempt in range(attempts + 1):
        try:
            response = await send_fn()
        except (httpx.ConnectError, httpx.ConnectTimeout) as e:
            last_exc = e
            if attempt == attempts:
                raise
            delay = backoff * (attempt + 1)
            logger.warning(
                "%s: transient connect failure (%s), retry %d/%d in %.1fs",
                operation, e, attempt + 1, attempts, delay,
            )
            await asyncio.sleep(delay)
            continue

        if response.status_code not in _RETRYABLE_STATUS_CODES or attempt == attempts:
            return response

        delay = backoff * (attempt + 1)
        logger.warning(
            "%s: transient status %s, retry %d/%d in %.1fs",
            operation, response.status_code, attempt + 1, attempts, delay,
        )
        await asyncio.sleep(delay)

    raise last_exc  # pragma: no cover — loop above always returns or raises first


async def send_with_retry(
    send_fn: Callable[[], Awaitable[httpx.Response]],
    *,
    operation: str = "request",
    attempts: Optional[int] = None,
    backoff: Optional[float] = None,
) -> httpx.Response:
    """Same as request_with_retry(), but also raises for a non-2xx final status."""
    response = await request_with_retry(send_fn, operation=operation, attempts=attempts, backoff=backoff)
    response.raise_for_status()
    return response


@asynccontextmanager
async def stream_with_retry(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    operation: str = "stream",
    attempts: Optional[int] = None,
    backoff: Optional[float] = None,
    **kwargs: Any,
) -> AsyncIterator[httpx.Response]:
    """
    Opens a streaming (SSE) request with the same retry policy as
    send_with_retry(), but scoped to connecting + checking the status:
    once this context manager has yielded the response, the body is
    being consumed by the caller — possibly already forwarded onward
    chunk by chunk — so a later failure is never retried here.

    Not used by anything in stls-core itself today (its own handshake
    calls are non-streaming) — kept here because stls-a2a's streaming
    call sites (SecureA2ATransportAdapter.stream_secure_message,
    A2AClient.stream) need the exact same policy and have no better
    place to get it from than this shared module.
    """
    attempts = HTTP_RETRY_ATTEMPTS if attempts is None else attempts
    backoff = HTTP_RETRY_BACKOFF_SECONDS if backoff is None else backoff
    last_exc: Optional[Exception] = None

    for attempt in range(attempts + 1):
        cm = client.stream(method, url, **kwargs)
        try:
            resp = await cm.__aenter__()
        except (httpx.ConnectError, httpx.ConnectTimeout) as e:
            last_exc = e
            if attempt == attempts:
                raise
            delay = backoff * (attempt + 1)
            logger.warning(
                "%s: transient connect failure (%s), retry %d/%d in %.1fs",
                operation, e, attempt + 1, attempts, delay,
            )
            await asyncio.sleep(delay)
            continue

        try:
            resp.raise_for_status()
        except httpx.HTTPStatusError as e:
            # Reads the body WHILE still inside this attempt, before closing
            # it — once closed, response.aread() raises httpx.StreamClosed.
            # A non-retryable status (e.g. 401 identity challenge) needs its
            # body readable by the caller's except clause (hard-won lesson,
            # see stls-a2a's stls_a2a_integration.py's stream_secure_message
            # history).
            await resp.aread()
            await cm.__aexit__(type(e), e, e.__traceback__)
            if e.response.status_code not in _RETRYABLE_STATUS_CODES or attempt == attempts:
                raise
            last_exc = e
            delay = backoff * (attempt + 1)
            logger.warning(
                "%s: transient status %s, retry %d/%d in %.1fs",
                operation, e.response.status_code, attempt + 1, attempts, delay,
            )
            await asyncio.sleep(delay)
            continue

        try:
            yield resp
        finally:
            await cm.__aexit__(None, None, None)
        return

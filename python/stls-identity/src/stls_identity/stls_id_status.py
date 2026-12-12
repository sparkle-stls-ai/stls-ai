"""
stls_identity.status
=====================

BitstringStatusList backing store.

Same shape as the existing stls:revoked pattern (RedisKeyCache /
auth_store.py) — a Redis SET flips to a bitstring only in its *published*
form. Internally it's still one Redis key per Governing Authority holding
a packed bit array, mutated with the same Lua-atomic discipline already
used elsewhere in stls-core, so:

    - allocate_index() / revoke() are O(1) atomic Redis operations
    - no read-modify-write race across replicas (same reasoning that led
      to the leader-election refresh pattern in ApiKeyManager)
    - the published document (publish()) is a cheap, cacheable snapshot —
      not recomputed per verification request

MRI (5-minute freshness guarantee): enforced by the caller (verifier.py),
which must treat a cached status document older than MRI_SECONDS as
untrustworthy and re-fetch — fail-closed, same posture as the rest of
stls-core's auth path.
"""

from __future__ import annotations

import asyncio
import base64
import gzip
import datetime as dt
import ipaddress
import json
import os
import socket
from urllib.parse import urlparse

import httpx
import redis.asyncio as redis

from .stls_id_models import VerifiableCredential

MRI_SECONDS = 300  # 5 minutes — matches the revocation freshness requirement

# issue #101: a status-list response is a tiny packed bitstring, even at
# huge scale (hundreds of thousands of credentials still gzip/base64 down
# to a few KB) — 10 MiB is enormous headroom, not a tight limit, chosen
# only to put a hard ceiling on an unbounded read.
MAX_STATUS_LIST_RESPONSE_BYTES = 10 * 1024 * 1024

# Off by default, and narrow even when on: a single-machine sample run
# (identity_manager/grantor_agent issuing credentials whose
# statusListCredential points at http://localhost:...) can otherwise
# NEVER pass the issue #101 guard below, since it rejects both the
# scheme and the loopback address unconditionally. This flag lets the
# scheme check pass for plain http AND the address check pass for a
# loopback address, but ONLY when both hold at once — a private
# (non-loopback) address, or an http URL to a non-loopback host, is
# still rejected even with this set, so turning it on cannot widen the
# SSRF surface beyond this machine's own loopback interface.
STATUS_LIST_ALLOW_INSECURE_LOOPBACK = (
    os.environ.get("STATUS_LIST_ALLOW_INSECURE_LOOPBACK", "false").strip().lower() == "true"
)

_STATUS_LIST_KEY = "stls:identity:statuslist:{authority_id}"
_NEXT_INDEX_KEY = "stls:identity:statuslist:{authority_id}:next_index"

# Lua: atomically grow the bitstring (if needed) and set a single bit.
# Mirrors the atomic-script discipline already used for stls:revoked.
#
# NOTE: Redis embeds Lua 5.1, which has NO `//` floor-division operator
# (that's Lua 5.3+) — using it here fails at script-compile time with
# "unexpected symbol near '/'". math.floor(a / b) is the 5.1-compatible
# equivalent. Caught by test_status_list_redis.py against a real Redis
# instance; an in-memory Python stub can never catch this class of bug.
_SET_BIT_LUA = """
local key = KEYS[1]
local index = tonumber(ARGV[1])
local byte_index = math.floor(index / 8)
local needed_len = byte_index + 1
local cur_len = redis.call('STRLEN', key)
if cur_len < needed_len then
    redis.call('SETRANGE', key, needed_len - 1, '\\0')
end
redis.call('SETBIT', key, index, 1)
return 1
"""


class StatusListManager:
    """One instance per Governing Authority (i.e. per Sofia deployment)."""

    def __init__(self, redis_client: redis.Redis, authority_id: str):
        self._r = redis_client
        self._authority_id = authority_id
        self._list_key = _STATUS_LIST_KEY.format(authority_id=authority_id)
        self._next_index_key = _NEXT_INDEX_KEY.format(authority_id=authority_id)
        self._set_bit_script = self._r.register_script(_SET_BIT_LUA)

    async def allocate_index(self) -> int:
        """Called once per credential, at issuance time. INCR is atomic —
        no two credentials ever collide on the same statusListIndex, even
        across concurrent issuers (same guarantee UUID4 session_id gives
        the handshake today, just via Redis INCR instead of randomness)."""
        return await self._r.incr(self._next_index_key) - 1

    async def revoke(self, index: int) -> None:
        await self._set_bit_script(keys=[self._list_key], args=[index])

    async def is_revoked(self, index: int) -> bool:
        bit = await self._r.getbit(self._list_key, index)
        return bool(bit)

    async def publish(self) -> tuple[str, dt.datetime]:
        """Returns (base64url-encoded gzip bitstring, generated_at) ready
        to drop into StatusListCredential.encoded_list. Call this from a
        BackgroundRefresher-style periodic task (same pattern as the
        existing 300s refresh loop) and cache the result — verifiers must
        never trigger a fresh Redis read per-request."""
        raw = await self._r.get(self._list_key) or b""
        compressed = gzip.compress(raw)
        encoded = base64.urlsafe_b64encode(compressed).decode("ascii")
        return encoded, dt.datetime.now(dt.timezone.utc)


async def _resolve_safe_address(
    host: str, *, allow_loopback: bool = False,
) -> tuple[str, socket.AddressFamily]:
    """
    SSRF guard (issue #101) for fetch_status_bit() below. Resolves
    `host` ourselves and returns ONE address literal + family to
    connect to, having checked EVERY address the host resolves to —
    same posture as the identical guard already used for
    stls-a2a's remote FileReference downloads
    (stls_a2a_google_adapter.py:_assert_safe_remote_file_url): reject
    the whole host if ANY resolved address is non-public (private,
    loopback, link-local — which also covers cloud instance metadata
    endpoints like 169.254.169.254 — reserved, multicast or
    unspecified), rather than merely skipping the bad ones.

    `allow_loopback` (STATUS_LIST_ALLOW_INSECURE_LOOPBACK, see above)
    only lifts the loopback leg of that check — private/link-local/
    reserved/multicast/unspecified addresses are still rejected
    regardless, so this cannot be used to reach anything beyond the
    local machine itself.

    Returning a specific address (not just validating the hostname) is
    what lets the caller connect directly to it, pinning the real
    connection to what was actually checked here — resolving the
    hostname again at connect time, as a plain `client.get(url)` would,
    reopens exactly the DNS-rebinding gap this function exists to close
    (a second lookup, moments later, could answer differently).
    """
    try:
        addrinfo = await asyncio.get_running_loop().getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise ValueError(f"could not resolve status list host {host!r}: {exc}") from exc

    for family, _type, _proto, _canon, sockaddr in addrinfo:
        ip = ipaddress.ip_address(sockaddr[0])
        if allow_loopback and ip.is_loopback:
            continue
        if (
            ip.is_private or ip.is_loopback or ip.is_link_local
            or ip.is_reserved or ip.is_multicast or ip.is_unspecified
        ):
            raise ValueError(
                f"status list host {host!r} resolves to a non-public address ({ip})"
            )

    family, _type, _proto, _canon, sockaddr = addrinfo[0]
    return sockaddr[0], family


async def fetch_status_bit(
    status_list_url: str, index: int, *, transport: httpx.AsyncBaseTransport | None = None,
) -> bool:
    """
    Verifier-side inverse of publish(): fetches a published
    StatusListCredential over HTTP and checks a single bit. Same
    encoding both ends (base64url + gzip) — only works against a
    document actually produced by publish() (or wire-compatible with
    it). Originally written in samples/server/sofia-admin's
    tools_identity.py (used there 3x), promoted here since it's
    generic — any verifier resolving ANY credential's own published
    status list needs exactly this, not just this package's own
    deployment.

    SSRF-hardened (issue #101): scheme restricted to https, the host is
    resolved and validated ourselves with the real connection PINNED to
    that validated address (see _resolve_safe_address() — closes DNS
    rebinding, not just a same-request-time check), redirects are
    rejected rather than followed (a safe URL could otherwise redirect
    to an unsafe one after the check above already passed), and the
    response body is capped at MAX_STATUS_LIST_RESPONSE_BYTES, read via
    streaming rather than buffered in one shot.

    STATUS_LIST_ALLOW_INSECURE_LOOPBACK=true (off by default) narrows
    both the scheme and loopback legs of that guard together, for a
    single-machine sample run where the issuer published its status
    list at http://localhost:.../... — see the module-level flag's own
    comment. Any non-loopback or non-http combination is still
    rejected exactly as before.

    `transport` is test-only (real callers never pass it): the address
    pinning/scheme/redirect checks above all run for real regardless —
    it only substitutes what happens AFTER that, so tests can control
    the HTTP response (status code, body, size) against a real,
    resolvable, intentionally-public hostname (e.g. example.com)
    without depending on a specific third party's actual response, and
    without needing a loopback-bound test server that this function's
    own SSRF guard would now correctly refuse to connect to.

    Raises on fetch failure or a missing/empty encodedList — fails
    loudly rather than silently treating "couldn't check" as "not
    revoked", same fail-closed posture as verify_not_revoked()'s MRI
    staleness check (stls_id_verifier.py).
    """
    parsed = urlparse(status_list_url)
    insecure_loopback = STATUS_LIST_ALLOW_INSECURE_LOOPBACK and parsed.scheme == "http"
    if parsed.scheme != "https" and not insecure_loopback:
        raise ValueError(
            f"unsupported scheme for status list URL: {parsed.scheme!r} (https required)"
        )
    host = parsed.hostname
    if not host:
        raise ValueError(f"status list URL has no host: {status_list_url!r}")

    address, family = await _resolve_safe_address(host, allow_loopback=insecure_loopback)
    ip_literal = f"[{address}]" if family == socket.AF_INET6 else address
    port = parsed.port or (80 if insecure_loopback else 443)
    pinned_url = parsed._replace(netloc=f"{ip_literal}:{port}").geturl()

    async with httpx.AsyncClient(
        timeout=10.0, follow_redirects=False, transport=transport,
    ) as client:
        async with client.stream(
            "GET", pinned_url,
            headers={"Host": host},
            extensions={"sni_hostname": host},
        ) as resp:
            if 300 <= resp.status_code < 400:
                raise ValueError(
                    f"status list URL {status_list_url!r} returned a redirect "
                    f"({resp.status_code}) — not following"
                )
            resp.raise_for_status()

            body = bytearray()
            async for chunk in resp.aiter_bytes():
                body += chunk
                if len(body) > MAX_STATUS_LIST_RESPONSE_BYTES:
                    raise ValueError(
                        f"status list response from {status_list_url!r} exceeds "
                        f"{MAX_STATUS_LIST_RESPONSE_BYTES} bytes — aborting"
                    )
    payload = json.loads(bytes(body))

    encoded_list = payload.get("encodedList", "")
    if not encoded_list:
        raise ValueError(f"empty or missing encodedList at {status_list_url}")

    padded = encoded_list + "=" * (-len(encoded_list) % 4)
    decompressed = gzip.decompress(base64.urlsafe_b64decode(padded))
    byte_idx, bit_idx = index // 8, index % 8
    return bool(len(decompressed) > byte_idx and (decompressed[byte_idx] >> (7 - bit_idx)) & 1)


async def fetch_remote_credential_status(
    credential: VerifiableCredential,
) -> tuple[dt.datetime, bool]:
    """
    Ready-to-use `status_resolver` for RequestPresentationVerifier
    (stls_id_request_verifier.py, issue #15 gap #1) — fetches the
    credential's OWN issuer-published status list
    (credentialStatus.statusListCredential) and checks its bit. Works
    for any credential whose issuer publishes a StatusListCredential
    this shape, not just this deployment's own — both the URL and the
    index come from the credential itself.
    """
    is_revoked = await fetch_status_bit(
        credential.credential_status.status_list_credential,
        credential.credential_status.status_list_index,
    )
    return dt.datetime.now(dt.timezone.utc), is_revoked
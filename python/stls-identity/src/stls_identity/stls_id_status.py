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
import logging
import os
import socket
from urllib.parse import urlparse

import httpx
import redis.asyncio as redis
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from typing import Awaitable, Callable

from .stls_id_models import StatusListCredential, VerifiableCredential
from .stls_id_signing import verify_credential_signature

logger = logging.getLogger(__name__)

KeyResolver = Callable[[str], Awaitable["Ed25519PublicKey | None"]]
"""Given a CredentialProof.verification_method id, resolves the Ed25519
public key that should have signed it, or None if unknown/untrusted.
Passed to fetch_status_bit()/fetch_remote_credential_status() (issue
#113) to authenticate a fetched StatusListCredential before trusting
its bits — the Governing Authority's own key is the right one to pass
here, resolved the same way request_presentation_verifier_from_env()
already resolves it for NetworkAuthorityCredential/OperationalCredential
verification, since the status list is signed by that same Authority
key."""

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
    status_list_url: str,
    index: int,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    key_resolver: "KeyResolver | None" = None,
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

    key_resolver (issue #113): omitting it (None, the default) is the
    LEGACY, UNAUTHENTICATED path — kept only so no existing caller
    breaks, NOT a recommended way to call this. It reads the status
    list as a raw, unsigned dict: the SSRF hardening above only
    protects WHERE the bytes come from, not WHETHER they were
    genuinely produced by the issuer — a compromised/malicious
    status-list host (or a replayed old response, see
    fetch_remote_credential_status()'s own docstring) could otherwise
    serve an arbitrary "not revoked" answer indefinitely. Every call
    on this path logs a WARNING (not silent — external review finding,
    2026-12) precisely so it's never an accidental default in
    anything that matters. Pass key_resolver to verify the document
    as a signed StatusListCredential instead: its `proof` is checked
    against whatever public key `key_resolver(verification_method_id)`
    resolves, BEFORE its bits are trusted.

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
    staleness check (stls_id_verifier.py). With a key_resolver, also
    raises on a missing/unsigned proof, an unknown/untrusted signer, or
    a signature that fails to verify — same fail-closed posture.
    """
    if key_resolver is None:
        logger.warning(
            "fetch_status_bit(%r): no key_resolver given — reading this "
            "status list UNAUTHENTICATED (legacy pre-#113 behavior). A "
            "compromised or spoofed status-list host could serve an "
            "arbitrary answer undetected. Pass key_resolver to verify its "
            "signature instead.",
            status_list_url,
        )
        payload = await _fetch_status_list_payload(status_list_url, transport=transport)
        encoded_list = payload.get("encodedList", "")
    else:
        credential = await _fetch_verified_status_list_credential(
            status_list_url, key_resolver=key_resolver, transport=transport,
        )
        encoded_list = credential.encoded_list
    return _status_bit_from_encoded_list(encoded_list, index)


async def _fetch_status_list_payload(
    status_list_url: str, *, transport: httpx.AsyncBaseTransport | None = None,
) -> dict:
    """SSRF-hardened (issue #101) HTTP fetch, shared by fetch_status_bit()
    and _fetch_verified_status_list_credential() below — see
    fetch_status_bit()'s own docstring for the full rationale of every
    check here (https-only, pinned resolved address, no redirects,
    size-capped streaming read). Returns the raw parsed JSON, not yet
    validated as a StatusListCredential — the caller decides whether to
    do that (fetch_status_bit()'s default, key_resolver-less path never
    did, and still doesn't, to stay byte-for-byte backward compatible)."""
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
    return json.loads(bytes(body))


async def _fetch_verified_status_list_credential(
    status_list_url: str,
    *,
    key_resolver: "KeyResolver",
    transport: httpx.AsyncBaseTransport | None = None,
) -> StatusListCredential:
    """Fetches and authenticates a StatusListCredential (issue #113):
    parses the raw JSON as a full StatusListCredential (not just a dict
    read of `encodedList`) and verifies its `proof` against whatever
    public key `key_resolver` resolves for the signing
    verification_method — BEFORE the caller trusts anything in it,
    including `encodedList` and `validFrom`."""
    payload = await _fetch_status_list_payload(status_list_url, transport=transport)
    credential = StatusListCredential.model_validate(payload)

    proof = credential.proof
    if proof is None:
        raise ValueError(
            f"status list at {status_list_url!r} is unsigned, but a key_resolver "
            "was provided — refusing to trust an unauthenticated status list"
        )
    public_key = await key_resolver(proof.verification_method)
    if public_key is None:
        raise ValueError(
            f"unknown or untrusted status list signer: {proof.verification_method!r}"
        )
    if not verify_credential_signature(credential, public_key):
        raise ValueError(f"status list signature verification failed for {status_list_url!r}")
    return credential


def _status_bit_from_encoded_list(encoded_list: str, index: int) -> bool:
    """Shared by fetch_status_bit()'s both paths (with and without a
    key_resolver) — the base64url+gzip decode and single-bit read,
    identical either way; only how `encoded_list` itself was obtained
    (and authenticated) differs upstream."""
    if not encoded_list:
        raise ValueError("empty or missing encodedList")

    padded = encoded_list + "=" * (-len(encoded_list) % 4)
    decompressed = gzip.decompress(base64.urlsafe_b64decode(padded))
    byte_idx, bit_idx = index // 8, index % 8
    return bool(len(decompressed) > byte_idx and (decompressed[byte_idx] >> (7 - bit_idx)) & 1)


async def fetch_remote_credential_status(
    credential: VerifiableCredential, *, key_resolver: "KeyResolver | None" = None,
) -> tuple[dt.datetime, bool]:
    """
    Ready-to-use `status_resolver` for RequestPresentationVerifier
    (stls_id_request_verifier.py, issue #15 gap #1) — fetches the
    credential's OWN issuer-published status list
    (credentialStatus.statusListCredential) and checks its bit. Works
    for any credential whose issuer publishes a StatusListCredential
    this shape, not just this deployment's own — both the URL and the
    index come from the credential itself.

    key_resolver (issue #113): omitting it (None, the default) is the
    LEGACY, UNAUTHENTICATED path, kept only for backward compatibility
    — NOT recommended (see fetch_status_bit()'s own docstring; this
    branch delegates to it, so the same WARNING log fires). Without
    it, "freshness" is purely OUR OWN fetch wall-clock time
    (`dt.datetime.now()` below), not anything the issuer attests to —
    a party that can intercept/replay the HTTP response (or a
    compromised/malicious status-list host) could serve a stale "not
    revoked" document indefinitely and it would look fresh, because
    freshness here would measure when *we* fetched it, not when the
    issuer *published* it. With a key_resolver, the
    document's signature is verified first (see
    _fetch_verified_status_list_credential() above), and the returned
    "fetch time" becomes the credential's own authenticated
    `valid_from` instead — a replayed old document now correctly reads
    as stale once enough real wall-clock time has passed since the
    issuer actually published it, regardless of when it was (re)served
    to us. Deliberately does NOT call fetch_status_bit() in this branch
    (which stays key_resolver-aware but boolean-only) — getting both
    the bit and the authenticated valid_from without fetching the
    document twice needs the credential itself, not just its bit.
    """
    url = credential.credential_status.status_list_credential
    index = credential.credential_status.status_list_index

    if key_resolver is None:
        is_revoked = await fetch_status_bit(url, index)
        return dt.datetime.now(dt.timezone.utc), is_revoked

    status_credential = await _fetch_verified_status_list_credential(url, key_resolver=key_resolver)
    is_revoked = _status_bit_from_encoded_list(status_credential.encoded_list, index)
    return status_credential.valid_from, is_revoked
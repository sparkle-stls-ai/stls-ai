"""
fetch_status_bit / fetch_remote_credential_status (stls_id_status.py) —
the Verifier-side inverse of StatusListManager.publish(), promoted from
samples/server/sofia-admin's tools_identity.py (used there 3x in
production) while scoping issue #15's follow-up (#45).

Issue #101 (security) rewrote these: fetch_status_bit() now requires
https and pins its real connection to a resolved address it has
checked itself (DNS-rebinding-safe), rejects redirects outright, and
caps the response size — all BEFORE the old happy-path tests' real
loopback HTTP server would even be reachable (loopback is exactly one
of the things this guard now refuses to connect to, by design). Tests
below therefore use httpx.MockTransport against a real, public,
intentionally-stable hostname (example.com) to exercise the actual
HTTP-response-handling logic deterministically, with the one
remaining real-network dependency being plain DNS resolution of that
hostname — not its content, which the mock fully controls.
"""

import base64
import datetime as dt
import gzip
import json

import httpx
import pytest

from stls_identity import (
    CredentialStatus,
    CredentialSubject,
    NetworkAuthorityCredential,
    fetch_remote_credential_status,
    fetch_status_bit,
)
from stls_identity.stls_id_status import MAX_STATUS_LIST_RESPONSE_BYTES, _resolve_safe_address

_SAFE_URL = "https://example.com/status-list"  # DNS only — body is mocked below


def _bitstring_with_bit_set(index: int, total_bytes: int = 4) -> bytes:
    raw = bytearray(total_bytes)
    raw[index // 8] |= 1 << (7 - index % 8)
    return bytes(raw)


def _encode(raw: bytes) -> str:
    """Same encoding StatusListManager.publish() produces."""
    return base64.urlsafe_b64encode(gzip.compress(raw)).decode("ascii")


def _json_transport(body: dict | None, *, status_code: int = 200) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        content = b"" if body is None else json.dumps(body).encode("utf-8")
        return httpx.Response(status_code, content=content)

    return httpx.MockTransport(handler)


def _oversized_transport() -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"x" * (MAX_STATUS_LIST_RESPONSE_BYTES + 1))

    return httpx.MockTransport(handler)


async def test_fetch_status_bit_true_when_bit_set():
    transport = _json_transport({"encodedList": _encode(_bitstring_with_bit_set(index=10))})

    assert await fetch_status_bit(_SAFE_URL, 10, transport=transport) is True
    assert await fetch_status_bit(_SAFE_URL, 11, transport=transport) is False


async def test_fetch_status_bit_raises_on_missing_encoded_list():
    transport = _json_transport({"encodedList": ""})

    with pytest.raises(ValueError, match="empty or missing"):
        await fetch_status_bit(_SAFE_URL, 0, transport=transport)


async def test_fetch_status_bit_raises_on_http_error_status():
    transport = _json_transport(None, status_code=500)

    with pytest.raises(httpx.HTTPStatusError):
        await fetch_status_bit(_SAFE_URL, 0, transport=transport)


async def test_fetch_status_bit_rejects_redirect_instead_of_following():
    transport = _json_transport(None, status_code=302)

    with pytest.raises(ValueError, match="redirect"):
        await fetch_status_bit(_SAFE_URL, 0, transport=transport)


async def test_fetch_status_bit_rejects_oversized_response():
    with pytest.raises(ValueError, match="exceeds"):
        await fetch_status_bit(_SAFE_URL, 0, transport=_oversized_transport())


async def test_fetch_status_bit_rejects_non_https_scheme():
    with pytest.raises(ValueError, match="https required"):
        await fetch_status_bit("http://example.com/status-list", 0)


@pytest.mark.parametrize("bad_host", ["127.0.0.1", "localhost", "169.254.169.254"])
async def test_resolve_safe_address_rejects_non_public_hosts(bad_host):
    with pytest.raises(ValueError, match="non-public address"):
        await _resolve_safe_address(bad_host)


async def test_fetch_status_bit_rejects_loopback_host_before_any_request():
    """The SSRF guard runs BEFORE the (mocked) transport is ever
    reached — passing a transport here proves the rejection comes from
    the address check, not from an actual connection attempt."""
    with pytest.raises(ValueError, match="non-public address"):
        await fetch_status_bit(
            "https://127.0.0.1/status-list", 0, transport=_json_transport({"encodedList": "x"}),
        )


async def test_fetch_status_bit_allows_http_loopback_when_flag_set(monkeypatch):
    """STATUS_LIST_ALLOW_INSECURE_LOOPBACK narrows the scheme+loopback
    legs together, for a single-machine sample run whose issuer
    publishes at http://localhost:... — see stls_id_status.py's own
    comment on the flag."""
    import stls_identity.stls_id_status as status_mod

    monkeypatch.setattr(status_mod, "STATUS_LIST_ALLOW_INSECURE_LOOPBACK", True)
    transport = _json_transport({"encodedList": _encode(_bitstring_with_bit_set(index=3))})

    assert await fetch_status_bit(
        "http://127.0.0.1:8000/status-list", 3, transport=transport,
    ) is True


async def test_fetch_status_bit_flag_does_not_widen_past_loopback(monkeypatch):
    """Even with the flag on, a non-loopback private address (not just
    any http URL) must still be rejected — the bypass is loopback-only,
    not "http is fine now"."""
    import stls_identity.stls_id_status as status_mod

    monkeypatch.setattr(status_mod, "STATUS_LIST_ALLOW_INSECURE_LOOPBACK", True)

    with pytest.raises(ValueError, match="non-public address"):
        await fetch_status_bit(
            "http://10.0.0.5/status-list", 0,
            transport=_json_transport({"encodedList": "x"}),
        )


async def test_fetch_remote_credential_status_reads_url_and_index_from_credential(monkeypatch):
    """fetch_remote_credential_status() is a thin wrapper that pulls
    url/index off the credential — verified here by substituting
    fetch_status_bit() itself, so this test doesn't also have to carry
    the SSRF-guarded real-fetch machinery exercised above."""
    seen = {}

    async def _fake_fetch_status_bit(url, index, **_kwargs):
        seen["url"] = url
        seen["index"] = index
        return True

    import stls_identity.stls_id_status as status_module

    monkeypatch.setattr(status_module, "fetch_status_bit", _fake_fetch_status_bit)

    credential = NetworkAuthorityCredential(
        id="urn:uuid:1", issuer="did:web:ga.example", valid_from=dt.datetime.now(dt.timezone.utc),
        credential_subject=CredentialSubject(id="did:web:agent", client_id="c1"),
        credential_status=CredentialStatus(
            id=f"{_SAFE_URL}#3", status_list_index=3, status_list_credential=_SAFE_URL,
        ),
    )

    fetch_time, is_revoked = await fetch_remote_credential_status(credential)

    assert seen == {"url": _SAFE_URL, "index": 3}
    assert is_revoked is True
    assert (dt.datetime.now(dt.timezone.utc) - fetch_time).total_seconds() < 5

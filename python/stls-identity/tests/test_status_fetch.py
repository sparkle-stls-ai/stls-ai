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
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from stls_identity import (
    CredentialStatus,
    CredentialSubject,
    NetworkAuthorityCredential,
    StatusListCredential,
    fetch_remote_credential_status,
    fetch_status_bit,
    sign_credential,
)
from stls_identity.stls_id_status import MAX_STATUS_LIST_RESPONSE_BYTES, _resolve_safe_address

_SAFE_URL = "https://example.com/status-list"  # DNS only — body is mocked below
_VM_ID = "did:web:ga.example#key-1"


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


def _signed_status_list_transport(
    *, signing_key: Ed25519PrivateKey, index: int, valid_from: dt.datetime | None = None,
) -> httpx.MockTransport:
    """Builds a real, signed StatusListCredential (same shape a sample
    bridge now publishes, issue #113) and serves it as the fetch
    response, so fetch_status_bit()'s/fetch_remote_credential_status()'s
    key_resolver path is exercised against the real wire shape rather
    than a hand-built dict."""
    credential = StatusListCredential(
        id=_SAFE_URL,
        issuer="did:web:ga.example",
        valid_from=valid_from or dt.datetime.now(dt.timezone.utc),
        encoded_list=_encode(_bitstring_with_bit_set(index=index)),
    )
    signed = sign_credential(credential, signing_key=signing_key, verification_method_id=_VM_ID)
    body = signed.model_dump(mode="json", by_alias=True, exclude_none=True)
    return _json_transport(body)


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


# ---------------------------------------------------------------------------
# key_resolver — authenticated fetch (issue #113)
# ---------------------------------------------------------------------------

async def test_fetch_status_bit_with_key_resolver_accepts_genuine_signature():
    key = Ed25519PrivateKey.generate()
    transport = _signed_status_list_transport(signing_key=key, index=10)

    async def resolver(vm_id):
        assert vm_id == _VM_ID
        return key.public_key()

    assert await fetch_status_bit(_SAFE_URL, 10, transport=transport, key_resolver=resolver) is True
    assert await fetch_status_bit(_SAFE_URL, 11, transport=transport, key_resolver=resolver) is False


async def test_fetch_status_bit_with_key_resolver_rejects_unsigned_document():
    """A key_resolver means the caller explicitly wants an authenticated
    fetch — an unsigned document must be refused, not silently trusted
    as it would be without key_resolver (the pre-#113, still-default
    behavior)."""
    transport = _json_transport({
        "id": _SAFE_URL, "issuer": "did:web:ga.example",
        "validFrom": dt.datetime.now(dt.timezone.utc).isoformat(),
        "encodedList": _encode(_bitstring_with_bit_set(index=0)),
    })

    async def resolver(vm_id):
        return Ed25519PrivateKey.generate().public_key()

    with pytest.raises(ValueError, match="unsigned"):
        await fetch_status_bit(_SAFE_URL, 0, transport=transport, key_resolver=resolver)


async def test_fetch_status_bit_with_key_resolver_rejects_unknown_signer():
    key = Ed25519PrivateKey.generate()
    transport = _signed_status_list_transport(signing_key=key, index=0)

    async def resolver(vm_id):
        return None  # unknown/untrusted verification method

    with pytest.raises(ValueError, match="unknown or untrusted"):
        await fetch_status_bit(_SAFE_URL, 0, transport=transport, key_resolver=resolver)


async def test_fetch_status_bit_with_key_resolver_rejects_wrong_key():
    """The resolver returns A key (not None) but the WRONG one for this
    signature — must fail verification, not merely "unknown signer"."""
    signing_key = Ed25519PrivateKey.generate()
    different_key = Ed25519PrivateKey.generate()
    transport = _signed_status_list_transport(signing_key=signing_key, index=0)

    async def resolver(vm_id):
        return different_key.public_key()

    with pytest.raises(ValueError, match="signature verification failed"):
        await fetch_status_bit(_SAFE_URL, 0, transport=transport, key_resolver=resolver)


async def test_fetch_status_bit_with_key_resolver_rejects_tampered_bits():
    """A genuine signature, but `encodedList` itself swapped out after
    signing (simulating a compromised/malicious status-list host
    serving different bits under an old, still-valid-looking proof) —
    must fail verification, not just silently read the tampered bits."""
    key = Ed25519PrivateKey.generate()
    credential = StatusListCredential(
        id=_SAFE_URL, issuer="did:web:ga.example",
        valid_from=dt.datetime.now(dt.timezone.utc),
        encoded_list=_encode(_bitstring_with_bit_set(index=0)),
    )
    signed = sign_credential(credential, signing_key=key, verification_method_id=_VM_ID)
    body = signed.model_dump(mode="json", by_alias=True, exclude_none=True)
    body["encodedList"] = _encode(_bitstring_with_bit_set(index=5))  # tampered, same proof
    transport = _json_transport(body)

    async def resolver(vm_id):
        return key.public_key()

    with pytest.raises(ValueError, match="signature verification failed"):
        await fetch_status_bit(_SAFE_URL, 0, transport=transport, key_resolver=resolver)


async def test_fetch_status_bit_without_key_resolver_ignores_signature_entirely():
    """Default (key_resolver=None) behavior is untouched by issue #113
    — an unsigned OR wrongly-signed document is still accepted exactly
    as before, since no caller asked for authentication."""
    transport = _json_transport({"encodedList": _encode(_bitstring_with_bit_set(index=7))})
    assert await fetch_status_bit(_SAFE_URL, 7, transport=transport) is True


async def test_fetch_remote_credential_status_uses_issuer_valid_from_when_verified(monkeypatch):
    """The actual freshness fix (issue #113): with a key_resolver, the
    returned "fetch time" is the credential's own authenticated
    valid_from, not our wall-clock fetch time — so a replayed old
    document (old valid_from) reads as stale to verify_not_revoked()'s
    MRI check regardless of when it was (re)served to us."""
    key = Ed25519PrivateKey.generate()
    old_valid_from = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=1)
    credential_doc = StatusListCredential(
        id=_SAFE_URL, issuer="did:web:ga.example",
        valid_from=old_valid_from,
        encoded_list=_encode(_bitstring_with_bit_set(index=3)),
    )
    signed = sign_credential(credential_doc, signing_key=key, verification_method_id=_VM_ID)
    body = signed.model_dump(mode="json", by_alias=True, exclude_none=True)

    import stls_identity.stls_id_status as status_module

    async def _fake_payload(url, *, transport=None):
        return body

    monkeypatch.setattr(status_module, "_fetch_status_list_payload", _fake_payload)

    async def resolver(vm_id):
        return key.public_key()

    credential = NetworkAuthorityCredential(
        id="urn:uuid:1", issuer="did:web:ga.example", valid_from=dt.datetime.now(dt.timezone.utc),
        credential_subject=CredentialSubject(id="did:web:agent", client_id="c1"),
        credential_status=CredentialStatus(
            id=f"{_SAFE_URL}#3", status_list_index=3, status_list_credential=_SAFE_URL,
        ),
    )

    fetch_time, is_revoked = await fetch_remote_credential_status(credential, key_resolver=resolver)

    assert fetch_time == old_valid_from
    assert is_revoked is True


async def test_fetch_remote_credential_status_without_key_resolver_uses_now():
    """Unchanged default: without a key_resolver, freshness is still our
    own fetch wall-clock time — exactly the pre-#113 behavior, proven
    directly rather than just asserted by the absence of a regression
    elsewhere."""
    async def _fake_fetch_status_bit(url, index, **_kwargs):
        return False

    import stls_identity.stls_id_status as status_module

    import unittest.mock
    with unittest.mock.patch.object(status_module, "fetch_status_bit", _fake_fetch_status_bit):
        credential = NetworkAuthorityCredential(
            id="urn:uuid:1", issuer="did:web:ga.example", valid_from=dt.datetime.now(dt.timezone.utc),
            credential_subject=CredentialSubject(id="did:web:agent", client_id="c1"),
            credential_status=CredentialStatus(
                id=f"{_SAFE_URL}#0", status_list_index=0, status_list_credential=_SAFE_URL,
            ),
        )
        fetch_time, _ = await fetch_remote_credential_status(credential)

    assert (dt.datetime.now(dt.timezone.utc) - fetch_time).total_seconds() < 5

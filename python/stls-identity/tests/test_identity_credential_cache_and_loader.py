"""
IdentityCredentialCache + load_identity_presenter() +
identity_challenge_handler_from_env() — issue #45's follow-up:
generalizing the per-agent "load my own identity as a presenter"
pattern first written ad hoc for samples/server/sofia-admin's
coordinator into a reusable package primitive.
"""

import datetime as dt

import pytest

from stls_identity import (
    CredentialStatus,
    CredentialSubject,
    IdentityCredentialCacheFactory,
    InMemoryIdentityCredentialCache,
    InMemoryIdentityKeystore,
    NetworkAuthorityCredential,
    Sentinel,
    bootstrap_signing_key,
    build_did_document,
    identity_challenge_handler_from_env,
    load_identity_presenter,
)
from stls_identity.stls_id_issuer import IdentityManager


class _InMemoryStatusListManager:
    def __init__(self):
        self._next = 0
        self._revoked = set()

    async def allocate_index(self):
        idx = self._next
        self._next += 1
        return idx

    async def revoke(self, index):
        self._revoked.add(index)

    async def is_revoked(self, index):
        return index in self._revoked


async def _noop_audit_hook(entry):
    pass


def _make_credential(*, valid_until=None, subject_did: str = "did:web:agent") -> NetworkAuthorityCredential:
    now = dt.datetime.now(dt.timezone.utc)
    return NetworkAuthorityCredential(
        id="urn:uuid:1", issuer="did:web:ga.example", valid_from=now, valid_until=valid_until,
        credential_subject=CredentialSubject(id=subject_did, client_id="agent-1"),
        credential_status=CredentialStatus(id="https://x/status#0", status_list_index=0, status_list_credential="https://x/status"),
    )


# ---------------------------------------------------------------------------
# IdentityCredentialCache (in-memory backend — real TTL/expiry logic)
# ---------------------------------------------------------------------------

def test_in_memory_cache_roundtrips():
    cache = InMemoryIdentityCredentialCache()
    credential = _make_credential(valid_until=dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=1))

    assert cache.get("agent-1") is None
    cache.set("agent-1", credential)
    assert cache.get("agent-1").id == credential.id


def test_in_memory_cache_rejects_already_expired_credential():
    cache = InMemoryIdentityCredentialCache()
    expired = _make_credential(valid_until=dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=1))

    cache.set("agent-1", expired)
    assert cache.get("agent-1") is None  # never cached in the first place


def test_in_memory_cache_expires_on_read_after_ttl():
    cache = InMemoryIdentityCredentialCache()
    credential = _make_credential(valid_until=dt.datetime.now(dt.timezone.utc) + dt.timedelta(milliseconds=1))
    cache.set("agent-1", credential)

    import time
    time.sleep(0.05)
    assert cache.get("agent-1") is None


def test_factory_defaults_to_memory_backend(monkeypatch):
    monkeypatch.delenv("IDENTITY_CREDENTIAL_CACHE_BACKEND", raising=False)
    cache = IdentityCredentialCacheFactory.build()
    assert isinstance(cache, InMemoryIdentityCredentialCache)


def test_factory_rejects_unknown_backend(monkeypatch):
    monkeypatch.setenv("IDENTITY_CREDENTIAL_CACHE_BACKEND", "nonsense")
    with pytest.raises(ValueError, match="not recognized"):
        IdentityCredentialCacheFactory.build()


# ---------------------------------------------------------------------------
# load_identity_presenter() — full real-crypto round trip
# ---------------------------------------------------------------------------

async def _bootstrap_and_issue(keystore, credential_cache, *, agent_id: str, host: str):
    """Mirrors bootstrap_agent_identity + issue_identity_credential_for_agent
    (tools_identity.py) at the primitive level, writing to the SAME two
    stores load_identity_presenter() reads from."""
    authority_did = "did:web:ga.example.com"
    authority_key, authority_pub, _ = bootstrap_signing_key("ga", keystore)
    authority_vm_id = f"{authority_did}#key-1"

    _, agent_pub, _ = bootstrap_signing_key(agent_id, keystore)
    doc = build_did_document(
        host=host, agent_path_segments=["agents", agent_id],
        governing_authority_did=authority_did, signing_public_key=agent_pub,
    )

    issuer = IdentityManager(
        governing_authority_did=authority_did, signing_key=authority_key,
        signing_verification_method_id=authority_vm_id,
        status_list_manager=_InMemoryStatusListManager(),
        status_list_publish_url="https://ga.example.com/identity/status-list",
        audit_hook=_noop_audit_hook,
    )
    credential = await issuer.issue_identity_credential(agent_did=doc.id, client_id=agent_id, roles=[])
    credential_cache.set(agent_id, credential)

    sentinel = Sentinel(trusted_issuer_keys={authority_vm_id: authority_pub, f"{doc.id}#key-1": agent_pub})
    return sentinel, doc.id


async def test_load_identity_presenter_returns_none_without_key(monkeypatch):
    monkeypatch.setenv("IDENTITY_KEYSTORE_BACKEND", "memory")
    monkeypatch.setenv("IDENTITY_CREDENTIAL_CACHE_BACKEND", "memory")
    assert load_identity_presenter("never-bootstrapped", governing_authority_host="x.example.com") is None


async def test_load_identity_presenter_full_roundtrip(monkeypatch):
    # IdentityKeystoreFactory/IdentityCredentialCacheFactory build a FRESH
    # backend instance per call — for "memory", that means
    # load_identity_presenter() would see an EMPTY store, not the one
    # _bootstrap_and_issue() just populated. Exercise the exact same
    # concern test_request_verifier.py and the others already avoid by
    # using real Redis-backed integration elsewhere; here, swap in
    # shared instances directly to prove the LOGIC (DID computation,
    # presenter construction, full Sentinel verification), independent
    # of which backend is selected.
    keystore = InMemoryIdentityKeystore()
    cache = InMemoryIdentityCredentialCache()
    monkeypatch.setattr(
        "stls_identity.stls_id_presentation.IdentityKeystoreFactory.build",
        staticmethod(lambda: keystore),
    )
    monkeypatch.setattr(
        "stls_identity.stls_id_presentation.IdentityCredentialCacheFactory.build",
        staticmethod(lambda: cache),
    )

    host = "requestor.example.com"
    sentinel, _ = await _bootstrap_and_issue(keystore, cache, agent_id="agent-42", host=host)

    presenter = load_identity_presenter("agent-42", governing_authority_host=host)
    assert presenter is not None

    challenge = "chal-123"
    headers = await presenter.on_challenge(challenge)
    assert list(headers.keys()) == ["X-STLS-Identity-Presentation"]

    import base64
    import json
    from stls_identity import VerifiablePresentation
    vp = VerifiablePresentation.model_validate(json.loads(base64.b64decode(headers["X-STLS-Identity-Presentation"])))
    await sentinel.verify_presentation_proof(vp, expected_challenge=challenge)  # must not raise


async def test_load_identity_presenter_picks_up_a_reissued_credential_live(monkeypatch):
    """issue #90, end-to-end through the REAL IdentityCredentialCacheFactory
    (NOT monkeypatched to a shared instance, unlike the roundtrip test
    above) — this is the part that actually proves the memory-backend
    singleton (stls_id_credential_cache.py) closes the gap: a presenter
    built ONCE keeps seeing whatever
    IdentityCredentialCacheFactory.build().get() returns right now,
    the same way it already would against a real shared Redis, with no
    presenter rebuild and no process restart in between.

    IdentityKeystoreFactory is still monkeypatched to a shared instance
    — its own memory-backend non-singleton behavior is a separate,
    deliberately untouched concern (the signing key never needs to
    change mid-process for THIS fix; key rotation is issue #42).
    """
    monkeypatch.setenv("IDENTITY_CREDENTIAL_CACHE_BACKEND", "memory")
    keystore = InMemoryIdentityKeystore()
    monkeypatch.setattr(
        "stls_identity.stls_id_presentation.IdentityKeystoreFactory.build",
        staticmethod(lambda: keystore),
    )

    host = "requestor.example.com"
    # The REAL factory — no monkeypatching of IdentityCredentialCacheFactory.build
    # at all here, exactly what agent_coordinator.py/identity_manager
    # actually call in production.
    sentinel, agent_did = await _bootstrap_and_issue(
        keystore, IdentityCredentialCacheFactory.build(), agent_id="agent-90", host=host,
    )

    presenter = load_identity_presenter("agent-90", governing_authority_host=host)
    assert presenter is not None

    import base64
    import json
    from stls_identity import VerifiablePresentation

    challenge_1 = "chal-90-a"
    headers_1 = await presenter.on_challenge(challenge_1)
    vp1 = VerifiablePresentation.model_validate(json.loads(base64.b64decode(headers_1["X-STLS-Identity-Presentation"])))
    await sentinel.verify_presentation_proof(vp1, expected_challenge=challenge_1)
    (original,) = Sentinel.unpack_presentation(vp1)

    # identity_manager reissues this SAME agent's credential — through
    # a SEPARATE IdentityCredentialCacheFactory.build() call, exactly
    # like a different request/process would. No presenter rebuild.
    reissued = _make_credential(
        valid_until=dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=1), subject_did=agent_did,
    )
    reissued.id = "urn:uuid:reissued-90"
    IdentityCredentialCacheFactory.build().set("agent-90", reissued)

    challenge_2 = "chal-90-b"
    headers_2 = await presenter.on_challenge(challenge_2)
    vp2 = VerifiablePresentation.model_validate(json.loads(base64.b64decode(headers_2["X-STLS-Identity-Presentation"])))
    await sentinel.verify_presentation_proof(vp2, expected_challenge=challenge_2)  # holder binding unaffected
    (refreshed,) = Sentinel.unpack_presentation(vp2)

    assert original.id != reissued.id
    assert refreshed.id == "urn:uuid:reissued-90"


# ---------------------------------------------------------------------------
# load_identity_presenter() verification_method_id resolution (issue #42)
# ---------------------------------------------------------------------------

async def test_load_identity_presenter_resolves_verification_method_id_when_omitted(monkeypatch):
    """verification_method_id omitted (the common case, e.g. from
    identity_challenge_handler_from_env()) — load_identity_presenter()
    must wire a verification_method_id_resolver automatically, instead
    of just defaulting to the stale "{holder_did}#key-1" the way it
    did before this fix."""
    import base64
    import json
    from stls_identity import VerifiablePresentation

    keystore = InMemoryIdentityKeystore()
    cache = InMemoryIdentityCredentialCache()
    monkeypatch.setattr(
        "stls_identity.stls_id_presentation.IdentityKeystoreFactory.build",
        staticmethod(lambda: keystore),
    )
    monkeypatch.setattr(
        "stls_identity.stls_id_presentation.IdentityCredentialCacheFactory.build",
        staticmethod(lambda: cache),
    )

    async def _fake_resolver(agent_id):
        assert agent_id == "agent-42-rotated"
        return "did:web:requestor.example.com:agents:agent-42-rotated#key-2"

    monkeypatch.setattr(
        "stls_identity.stls_id_presentation.resolve_current_verification_method_id",
        _fake_resolver,
    )

    host = "requestor.example.com"
    await _bootstrap_and_issue(keystore, cache, agent_id="agent-42-rotated", host=host)

    presenter = load_identity_presenter("agent-42-rotated", governing_authority_host=host)
    assert presenter is not None

    headers = await presenter.on_challenge("chal-42-rotated")
    vp = VerifiablePresentation.model_validate(
        json.loads(base64.b64decode(headers["X-STLS-Identity-Presentation"]))
    )
    assert vp.proof.verification_method == "did:web:requestor.example.com:agents:agent-42-rotated#key-2"


async def test_load_identity_presenter_explicit_verification_method_id_skips_resolver(monkeypatch):
    """An explicit verification_method_id (e.g. already resolved by the
    caller, like tools_delegation.py's _get_delegation_manager() does)
    must be used as-is — no resolver ever wired, no resolve call."""
    import base64
    import json
    from stls_identity import VerifiablePresentation

    keystore = InMemoryIdentityKeystore()
    cache = InMemoryIdentityCredentialCache()
    monkeypatch.setattr(
        "stls_identity.stls_id_presentation.IdentityKeystoreFactory.build",
        staticmethod(lambda: keystore),
    )
    monkeypatch.setattr(
        "stls_identity.stls_id_presentation.IdentityCredentialCacheFactory.build",
        staticmethod(lambda: cache),
    )

    def _must_not_be_called(*args, **kwargs):
        raise AssertionError("resolve_current_verification_method_id must not be called "
                              "when verification_method_id is passed explicitly")

    monkeypatch.setattr(
        "stls_identity.stls_id_presentation.resolve_current_verification_method_id",
        _must_not_be_called,
    )

    host = "requestor.example.com"
    await _bootstrap_and_issue(keystore, cache, agent_id="agent-42-explicit", host=host)

    presenter = load_identity_presenter(
        "agent-42-explicit", governing_authority_host=host,
        verification_method_id="did:web:requestor.example.com:agents:agent-42-explicit#key-9",
    )
    assert presenter is not None

    headers = await presenter.on_challenge("chal-42-explicit")
    vp = VerifiablePresentation.model_validate(
        json.loads(base64.b64decode(headers["X-STLS-Identity-Presentation"]))
    )
    assert vp.proof.verification_method == "did:web:requestor.example.com:agents:agent-42-explicit#key-9"


# ---------------------------------------------------------------------------
# IdentityCredentialCacheFactory memory-backend singleton (issue #90)
# ---------------------------------------------------------------------------

def test_memory_backend_is_a_singleton_within_the_process(monkeypatch):
    monkeypatch.setenv("IDENTITY_CREDENTIAL_CACHE_BACKEND", "memory")
    IdentityCredentialCacheFactory.reset_memory_singleton()

    first = IdentityCredentialCacheFactory.build()
    second = IdentityCredentialCacheFactory.build()
    assert first is second

    credential = _make_credential(valid_until=dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=1))
    first.set("agent-x", credential)
    assert IdentityCredentialCacheFactory.build().get("agent-x") is not None


def test_reset_memory_singleton_drops_previously_cached_state(monkeypatch):
    monkeypatch.setenv("IDENTITY_CREDENTIAL_CACHE_BACKEND", "memory")
    IdentityCredentialCacheFactory.reset_memory_singleton()

    credential = _make_credential(valid_until=dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=1))
    IdentityCredentialCacheFactory.build().set("agent-x", credential)

    IdentityCredentialCacheFactory.reset_memory_singleton()
    assert IdentityCredentialCacheFactory.build().get("agent-x") is None


# ---------------------------------------------------------------------------
# identity_challenge_handler_from_env() — the single-env-var wiring
# ---------------------------------------------------------------------------

def test_handler_from_env_returns_none_when_agent_id_unset(monkeypatch):
    monkeypatch.delenv("IDENTITY_AGENT_ID", raising=False)
    assert identity_challenge_handler_from_env() is None


def test_handler_from_env_raises_when_host_missing(monkeypatch):
    monkeypatch.setenv("IDENTITY_AGENT_ID", "some-agent")
    monkeypatch.delenv("GOVERNING_AUTHORITY_HOST", raising=False)
    with pytest.raises(ValueError, match="GOVERNING_AUTHORITY_HOST"):
        identity_challenge_handler_from_env()


def test_handler_from_env_returns_none_when_agent_not_bootstrapped(monkeypatch):
    monkeypatch.setenv("IDENTITY_AGENT_ID", "ghost-agent")
    monkeypatch.setenv("GOVERNING_AUTHORITY_HOST", "x.example.com")
    monkeypatch.setenv("IDENTITY_KEYSTORE_BACKEND", "memory")
    monkeypatch.setenv("IDENTITY_CREDENTIAL_CACHE_BACKEND", "memory")
    assert identity_challenge_handler_from_env() is None

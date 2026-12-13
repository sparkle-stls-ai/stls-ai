"""
CachedStatusResolver / StatusCacheBase (stls_id_status_cache.py, issue
#84) — caches fetch_remote_credential_status()'s result for 60s by
default, strictly below MRI_SECONDS (300s, stls_id_verifier.py), and
supports active eviction on revoke so IdentityManager.revoke()/
DelegationManager.revoke() don't leave a verifier reading a
pre-revocation cache hit for up to the full TTL.
"""

import datetime as dt

import pytest

from stls_identity import (
    CachedStatusResolver,
    CredentialStatus,
    CredentialSubject,
    DEFAULT_STATUS_CACHE_TTL_SECONDS,
    DelegationManager,
    IdentityManager,
    InMemoryIdentityKeystore,
    InMemoryStatusCache,
    MRI_SECONDS,
    NetworkAuthorityCredential,
    StatusCacheFactory,
    bootstrap_signing_key,
    build_did_document,
    status_cache_key,
)

_URL = "https://ga.example/identity/status-list"


def _credential(index: int) -> NetworkAuthorityCredential:
    return NetworkAuthorityCredential(
        id=f"urn:uuid:cred-{index}",
        issuer="did:web:ga.example",
        valid_from=dt.datetime.now(dt.timezone.utc),
        credential_subject=CredentialSubject(id="did:web:ga.example:agents:a", client_id="a"),
        credential_status=CredentialStatus(id=f"{_URL}#{index}", status_list_index=index, status_list_credential=_URL),
    )


class _InMemoryStatusListManager:
    """Same stand-in used by test_delegation.py/test_w185_alignment.py."""

    def __init__(self):
        self._next = 0
        self._revoked: set[int] = set()

    async def allocate_index(self) -> int:
        idx = self._next
        self._next += 1
        return idx

    async def revoke(self, index: int) -> None:
        self._revoked.add(index)

    async def is_revoked(self, index: int) -> bool:
        return index in self._revoked


async def _noop_audit_hook(entry) -> None:
    pass


@pytest.fixture(autouse=True)
def _reset_status_cache_singleton():
    StatusCacheFactory.reset_memory_singleton()
    yield
    StatusCacheFactory.reset_memory_singleton()


# ---------------------------------------------------------------------------
# InMemoryStatusCache — primitive behavior
# ---------------------------------------------------------------------------

async def test_in_memory_status_cache_round_trip():
    cache = InMemoryStatusCache()
    now = dt.datetime.now(dt.timezone.utc)

    assert await cache.get("k") is None
    await cache.put("k", now, False, ttl_seconds=60)
    assert await cache.get("k") == (now, False)


async def test_in_memory_status_cache_zero_ttl_is_noop():
    cache = InMemoryStatusCache()
    await cache.put("k", dt.datetime.now(dt.timezone.utc), True, ttl_seconds=0)
    assert await cache.get("k") is None


async def test_in_memory_status_cache_expires_after_ttl(monkeypatch):
    import stls_identity.stls_id_status_cache as mod

    cache = InMemoryStatusCache()
    clock = [1000.0]
    monkeypatch.setattr(mod.time, "monotonic", lambda: clock[0])

    await cache.put("k", dt.datetime.now(dt.timezone.utc), False, ttl_seconds=60)
    clock[0] += 61
    assert await cache.get("k") is None


async def test_in_memory_status_cache_evict_removes_entry():
    cache = InMemoryStatusCache()
    await cache.put("k", dt.datetime.now(dt.timezone.utc), False, ttl_seconds=60)
    await cache.evict("k")
    assert await cache.get("k") is None

    # Evicting an absent key is a no-op, not an error.
    await cache.evict("absent")


def test_status_cache_key_matches_credential_fields():
    cred = _credential(7)
    assert status_cache_key(
        cred.credential_status.status_list_credential, cred.credential_status.status_list_index,
    ) == f"{_URL}#7"


# ---------------------------------------------------------------------------
# StatusCacheFactory — memory backend is a process-wide singleton
# ---------------------------------------------------------------------------

def test_status_cache_factory_memory_backend_is_a_singleton(monkeypatch):
    monkeypatch.delenv("STATUS_CACHE_BACKEND", raising=False)
    first = StatusCacheFactory.build()
    second = StatusCacheFactory.build()
    assert first is second


def test_status_cache_factory_rejects_unknown_backend(monkeypatch):
    monkeypatch.setenv("STATUS_CACHE_BACKEND", "carrier-pigeon")
    with pytest.raises(ValueError):
        StatusCacheFactory.build()


# ---------------------------------------------------------------------------
# CachedStatusResolver
# ---------------------------------------------------------------------------

async def test_cached_status_resolver_hits_cache_on_second_call():
    calls = []

    async def resolver(credential):
        calls.append(credential.id)
        return dt.datetime.now(dt.timezone.utc), False

    cached = CachedStatusResolver(resolver, cache=InMemoryStatusCache(), ttl_seconds=60)
    cred = _credential(1)

    await cached(cred)
    await cached(cred)

    assert calls == [cred.id], "second call must be served from cache, not re-invoke the resolver"


async def test_cached_status_resolver_different_index_is_a_separate_entry():
    calls = []

    async def resolver(credential):
        calls.append(credential.credential_status.status_list_index)
        return dt.datetime.now(dt.timezone.utc), False

    cached = CachedStatusResolver(resolver, cache=InMemoryStatusCache(), ttl_seconds=60)
    await cached(_credential(1))
    await cached(_credential(2))

    assert calls == [1, 2]


async def test_cached_status_resolver_ttl_defaults_to_60s(monkeypatch):
    monkeypatch.delenv("STATUS_CACHE_TTL", raising=False)

    async def resolver(credential):
        return dt.datetime.now(dt.timezone.utc), False

    cached = CachedStatusResolver(resolver)
    assert cached._ttl == DEFAULT_STATUS_CACHE_TTL_SECONDS == 60


async def test_cached_status_resolver_clamps_ttl_below_mri():
    async def resolver(credential):
        return dt.datetime.now(dt.timezone.utc), False

    cached = CachedStatusResolver(resolver, ttl_seconds=MRI_SECONDS)
    assert cached._ttl == MRI_SECONDS - 1


async def test_cached_status_resolver_evict_forces_a_fresh_fetch():
    calls = []

    async def resolver(credential):
        calls.append(1)
        return dt.datetime.now(dt.timezone.utc), False

    cache = InMemoryStatusCache()
    cached = CachedStatusResolver(resolver, cache=cache, ttl_seconds=60)
    cred = _credential(3)

    await cached(cred)
    await cached.evict(cred.credential_status.status_list_credential, cred.credential_status.status_list_index)
    await cached(cred)

    assert len(calls) == 2, "a lookup right after eviction must re-invoke the resolver, not hit a stale cache entry"


async def test_cached_status_resolver_reflects_revoked_result_after_revocation():
    """End-to-end within this module: a credential cached as 'not
    revoked', revoked, then evicted — the very next lookup must see
    the real, current status, not the pre-revocation cache hit."""
    revoked_flag = {"value": False}

    async def resolver(credential):
        return dt.datetime.now(dt.timezone.utc), revoked_flag["value"]

    cache = InMemoryStatusCache()
    cached = CachedStatusResolver(resolver, cache=cache, ttl_seconds=60)
    cred = _credential(4)

    _, is_revoked = await cached(cred)
    assert is_revoked is False

    revoked_flag["value"] = True  # the real status list bit has flipped...
    _, is_revoked = await cached(cred)
    assert is_revoked is False, "still serving the pre-revocation cache hit, as expected before eviction"

    await cached.evict(cred.credential_status.status_list_credential, cred.credential_status.status_list_index)
    _, is_revoked = await cached(cred)
    assert is_revoked is True


# ---------------------------------------------------------------------------
# Active eviction wired into IdentityManager.revoke() / DelegationManager.revoke()
# ---------------------------------------------------------------------------

async def test_identity_manager_revoke_evicts_the_shared_status_cache():
    keystore = InMemoryIdentityKeystore()
    authority_key, authority_pub, _ = bootstrap_signing_key("authority", keystore)

    status_cache = InMemoryStatusCache()
    status_list_manager = _InMemoryStatusListManager()
    issuer = IdentityManager(
        governing_authority_did="did:web:ga.example",
        signing_key=authority_key,
        signing_verification_method_id="did:web:ga.example#key-1",
        status_list_manager=status_list_manager,
        status_list_publish_url=_URL,
        audit_hook=_noop_audit_hook,
        status_cache=status_cache,
    )

    credential = await issuer.issue_identity_credential(agent_did="did:web:ga.example:agents:a", client_id="a")
    key = status_cache_key(
        credential.credential_status.status_list_credential, credential.credential_status.status_list_index,
    )
    await status_cache.put(key, dt.datetime.now(dt.timezone.utc), False, ttl_seconds=60)
    assert await status_cache.get(key) is not None

    await issuer.revoke(credential)

    assert await status_cache.get(key) is None, "revoke() must evict the cache entry, not just flip the status-list bit"


async def test_identity_manager_revoke_without_status_cache_does_not_raise():
    """status_cache is optional — a deployment not using
    CachedStatusResolver at all must still be able to revoke."""
    keystore = InMemoryIdentityKeystore()
    authority_key, authority_pub, _ = bootstrap_signing_key("authority", keystore)

    issuer = IdentityManager(
        governing_authority_did="did:web:ga.example",
        signing_key=authority_key,
        signing_verification_method_id="did:web:ga.example#key-1",
        status_list_manager=_InMemoryStatusListManager(),
        status_list_publish_url=_URL,
        audit_hook=_noop_audit_hook,
    )
    credential = await issuer.issue_identity_credential(agent_did="did:web:ga.example:agents:a", client_id="a")
    await issuer.revoke(credential)  # must not raise


async def test_delegation_manager_revoke_evicts_the_shared_status_cache():
    keystore = InMemoryIdentityKeystore()
    grantor_key, grantor_pub, _ = bootstrap_signing_key("grantor-agent", keystore)
    grantor_doc = build_did_document(
        host="ga.example", agent_path_segments=["agents", "grantor"],
        governing_authority_did="did:web:ga.example", signing_public_key=grantor_pub,
    )

    status_cache = InMemoryStatusCache()
    status_list_manager = _InMemoryStatusListManager()
    delegation = DelegationManager(
        grantor_did=grantor_doc.id,
        grantor_signing_key=grantor_key,
        grantor_verification_method_id=f"{grantor_doc.id}#key-1",
        status_list_manager=status_list_manager,
        status_list_publish_url=_URL,
        audit_hook=_noop_audit_hook,
        status_cache=status_cache,
    )

    grantor_identity_credential = NetworkAuthorityCredential(
        id="urn:uuid:grantor-identity",
        issuer="did:web:ga.example",
        valid_from=dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=1),
        credential_subject=CredentialSubject(id=grantor_doc.id, client_id="grantor-agent", roles=["grantor"]),
        credential_status=CredentialStatus(id=f"{_URL}#0", status_list_index=0, status_list_credential=_URL),
    )

    operational = await delegation.issue_operational_credential(
        grantor_identity_credential=grantor_identity_credential,
        requestor_did="did:web:ga.example:agents:requestor",
        requestor_client_id="requestor",
        scope={"action": "demo"},
    )

    key = status_cache_key(
        operational.credential_status.status_list_credential, operational.credential_status.status_list_index,
    )
    await status_cache.put(key, dt.datetime.now(dt.timezone.utc), False, ttl_seconds=60)
    assert await status_cache.get(key) is not None

    await delegation.revoke(operational)

    assert await status_cache.get(key) is None

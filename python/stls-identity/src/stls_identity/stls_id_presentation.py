"""
stls_identity.presentation
============================

Requestor-side construction of a VerifiablePresentation — the bundle
that actually travels with an A2A request (see models.py's
VerifiablePresentation docstring, and the "Cosa Viaggia, Cosa È
Pubblicato" slide).

This closes the previously-open question: "how does a Requestor attach
both an OperationalCredential and its Grantor's NetworkAuthorityCredential
to a single call?" — it builds one VerifiablePresentation containing
both, signed once with the Requestor's own key.
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import logging
import os
from typing import Awaitable, Callable, Union

import base58
import rfc8785
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .stls_id_credential_cache import IdentityCredentialCacheFactory, OperationalCredentialCacheFactory
from .stls_id_did import current_verification_method, domain_and_path_to_did
from .stls_id_keystore import IdentityKeystoreFactory
from .stls_id_models import (
    NetworkAuthorityCredential,
    OperationalCredential,
    PRESENTATION_HEADER,
    PresentationProof,
    VerifiablePresentation,
)
from .stls_id_postgres_store import PostgresDIDDocumentStore

logger = logging.getLogger(__name__)


def build_verifiable_presentation(
    *,
    holder_did: str,
    holder_signing_key: Ed25519PrivateKey,
    holder_verification_method_id: str,
    credentials: list[NetworkAuthorityCredential | OperationalCredential],
    challenge: str,
) -> VerifiablePresentation:
    """
    Builds and signs a VerifiablePresentation.

    Args:
        holder_did: the DID of the agent presenting this VP — the
            Requestor. Must be the DID whose key signs it (holder
            binding is what makes a captured VC unusable by anyone
            other than its rightful holder).
        credentials: for a plain identity call, a single-item list with
            the Requestor's own NetworkAuthorityCredential. For a
            delegated call, exactly two items: the OperationalCredential
            being presented, and the Grantor's own NetworkAuthorityCredential
            — both are required for the verifier's delegation-chain check.
        challenge: the nonce supplied by the verifier for THIS request
            (same role as HandshakeRequest.nonce in stls_core_handshake).
            The caller is responsible for obtaining it from whoever will
            verify this VP — this function does not fetch or generate one,
            reusing a challenge across requests would defeat its purpose.

    SECURITY: `challenge` (and the proof's other fields) MUST be part of
    what gets signed, not appended afterward — otherwise anyone holding
    a captured, validly-signed VP could overwrite `proof.challenge` with
    a newly-issued one and replay it, no private key needed, since the
    signature itself would never change. Fixed by signing over the
    proof-minus-proofValue alongside the presentation, mirrored exactly
    in Sentinel.verify_presentation_proof() (stls_id_verifier.py) — both
    sides must canonicalize the identical shape or every signature fails
    to verify.
    """
    now = dt.datetime.now(dt.timezone.utc)
    vp = VerifiablePresentation(holder=holder_did, verifiable_credential=credentials)
    vp.proof = PresentationProof(
        created=now,
        verification_method=holder_verification_method_id,
        challenge=challenge,
        proof_value="",  # placeholder — cannot sign over its own value
    )

    payload = vp.model_dump(mode="json", by_alias=True, exclude_none=True)
    del payload["proof"]["proofValue"]
    canonical = rfc8785.dumps(payload)
    signature = holder_signing_key.sign(canonical)

    vp.proof.proof_value = "z" + base58.b58encode(signature).decode("ascii")
    return vp


def attach_identity_presentation_header(vp: VerifiablePresentation) -> dict[str, str]:
    """
    Encodes a signed VerifiablePresentation for the wire (issue #15
    gap #1): base64 of its JSON serialization, under PRESENTATION_HEADER
    — the exact inverse of what RequestPresentationVerifier.verify_request()
    decodes server-side (a2a_request_verifier.py).
    """
    payload = vp.model_dump(mode="json", by_alias=True, exclude_none=True)
    encoded = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
    return {PRESENTATION_HEADER: encoded}


class IdentityPresenter:
    """
    Requestor-side convenience: holds one agent's holder identity
    (DID, signing key) and turns a server-issued challenge into
    ready-to-send headers.

    Built to be passed directly as stls-a2a's
    `identity_challenge_handler` (STLSHttpxTransport/
    ContextualSecureRemoteA2aAgent) — `presenter.on_challenge` matches
    that hook's `Callable[[str], dict[str, str]]` shape exactly, so
    stls-a2a never needs to import stls_identity itself.

    CREDENTIAL FRESHNESS (issue #90): pass either `credentials` (a
    fixed snapshot, signed on every challenge but never re-read after
    construction) or `credential_refresh` (a zero-arg callable invoked
    on EVERY on_challenge() call to re-resolve the current
    credential(s)) — never both. A presenter built once and kept alive
    for a whole process's lifetime (the common case: loaded at module
    import time, handed to a long-running agent/transport) MUST use
    `credential_refresh`, or a credential reissued later keeps being
    presented in its original, stale form until the process restarts —
    this is exactly what went wrong for samples/server/sofia-admin's
    coordinator (`_identity_challenge_handler` in agent_coordinator.py)
    before this fix: revoking+reissuing the SAME agent's credential
    required a restart to take effect, even though `on_challenge()`
    signed a fresh VP (fresh nonce, fresh proof) every time — the
    credential it signed OVER never changed.
    `load_identity_presenter()`/`load_delegation_presenter()` below
    both wire `credential_refresh` by default, mirroring the pattern
    already proven in production by the Grantor agent's
    `delegate_to_agent()` (tools_delegation.py): the signing key/DID
    stay cached for the process lifetime, but the credential content
    itself is re-read from the credential cache on every single call.

    VERIFICATION METHOD ID AFTER A KEY ROTATION (issue #42): pass
    `holder_verification_method_id` as a fixed string if the caller
    has already resolved it (e.g. tools_delegation.py's
    `_get_delegation_manager()`, which has its own reasons to do that
    synchronously before this class ever gets involved), OR pass
    `verification_method_id_resolver` (a zero-arg async callable) to
    have it resolved HERE instead, LAZILY, the first time
    `on_challenge()` actually runs — this is deliberately NOT
    attempted at construction time, since that's typically plain
    module-import time with no event loop available (see
    `load_identity_presenter()`'s own docstring). The resolved value is
    then cached for this presenter's whole lifetime: re-resolving on
    every single challenge would mean an extra Postgres round trip per
    outbound A2A call for no benefit, since `holder_signing_key` itself
    stays fixed for the process lifetime too (rotating the actual
    signing key material still needs a restart, by design — see issue
    #42's own comment thread for why). Resolving once, lazily, on
    first use is what makes a RESTART actually pick up a rotation
    correctly — without this, even a fresh process keeps presenting
    whatever `holder_verification_method_id` default it was
    constructed with, which is wrong the moment a rotation has
    happened. If the resolver returns None (unconfigured, or no DID
    Document on record — see `resolve_current_verification_method_id()`'s
    own docstring), falls back to the `holder_verification_method_id`
    passed at construction, unchanged.
    """

    def __init__(
        self,
        *,
        holder_did: str,
        holder_signing_key: Ed25519PrivateKey,
        holder_verification_method_id: str,
        credentials: list[NetworkAuthorityCredential | OperationalCredential] | None = None,
        credential_refresh: Callable[[], list[NetworkAuthorityCredential | OperationalCredential] | None] | None = None,
        verification_method_id_resolver: Callable[[], Awaitable[str | None]] | None = None,
    ):
        if credentials is None and credential_refresh is None:
            raise ValueError("IdentityPresenter requires either credentials or credential_refresh")
        self._holder_did = holder_did
        self._holder_signing_key = holder_signing_key
        self._holder_verification_method_id = holder_verification_method_id
        self._credentials = credentials
        self._credential_refresh = credential_refresh
        self._verification_method_id_resolver = verification_method_id_resolver
        self._verification_method_id_resolved = False

    async def on_challenge(self, challenge: str) -> dict[str, str]:
        """
        Builds a fresh VerifiablePresentation signed over `challenge`
        (a new one every call — build_verifiable_presentation() never
        reuses a signature across challenges, see its own docstring)
        and returns the header dict ready to merge into a request.

        `async` (issue #42) to allow `verification_method_id_resolver`
        (see class docstring) to run on the first call — stls-a2a's
        STLSHttpxTransport already tolerates either a sync dict return
        or an Awaitable[dict] from this exact hook (`_maybe_await()`),
        so this is not a breaking change for any real caller.

        When built with `credential_refresh` (issue #90), re-resolves
        the credential(s) to present FROM SCRATCH on every call —
        raises if they've disappeared entirely (revoked with nothing
        reissued yet) rather than silently presenting nothing or a
        stale copy.
        """
        credentials = self._credential_refresh() if self._credential_refresh is not None else self._credentials
        if not credentials:
            raise RuntimeError(
                f"{self._holder_did!r} has no identity credential available to "
                "present right now (revoked and not yet reissued?) — cannot "
                "answer this challenge."
            )
        if self._verification_method_id_resolver is not None and not self._verification_method_id_resolved:
            resolved = await self._verification_method_id_resolver()
            if resolved is not None:
                self._holder_verification_method_id = resolved
            self._verification_method_id_resolved = True
        vp = build_verifiable_presentation(
            holder_did=self._holder_did,
            holder_signing_key=self._holder_signing_key,
            holder_verification_method_id=self._holder_verification_method_id,
            credentials=credentials,
            challenge=challenge,
        )
        return attach_identity_presentation_header(vp)


def load_identity_presenter(
    agent_id: str,
    *,
    governing_authority_host: str,
    verification_method_id: str | None = None,
) -> IdentityPresenter | None:
    """
    Loads an already-bootstrapped-and-issued agent's identity as an
    IdentityPresenter — generalizes a pattern first written ad hoc for
    samples/server/sofia-admin's coordinator (issue #45) into a
    reusable primitive: any Requestor that already has a signing key in
    IdentityKeystoreFactory and a cached credential in
    IdentityCredentialCacheFactory can load itself with this one call,
    instead of hand-rolling key/credential/DID resolution per agent.

    Reads from the SAME two persistent stores regardless of which path
    bootstrapped/issued the identity (a one-off script, or a
    conversational tool call) — nothing here is a one-shot local-file
    snapshot, so whichever path ran most recently is what this picks up
    on the caller's next restart.

    Args:
        agent_id: the agent's own identifier — same one passed to
            bootstrap_agent_identity()/issue_identity_credential_for_agent()
            (or equivalent) when it was provisioned.
        governing_authority_host: the host segment of the Governing
            Authority's own did:web — used to recompute this agent's DID
            locally (domain_and_path_to_did() is a pure function, no I/O;
            did:web construction never needs a lookup).
        verification_method_id: the CURRENT verification method id to
            present with, if the caller already knows it (e.g. via
            current_verification_method() on this agent's own
            DIDDocument, resolved separately — this function stays sync
            and never touches DIDDocumentStoreBase itself). Omitted
            (the common case — every real caller today): resolved
            automatically and lazily instead, the first time the
            returned presenter's on_challenge() actually runs (see
            IdentityPresenter's own docstring and
            resolve_current_verification_method_id()) — correct even
            right after this agent's key has been rotated, as long as
            IDENTITY_PG_DSN is configured; degrades gracefully (with a
            logged warning) to the "{holder_did}#key-1" default
            otherwise, identical to this function's old behavior.

    Returns:
        None if the agent has no signing key yet, or no cached
        credential yet (bootstrapped but never issued one) — the
        caller's own identity_challenge_handler should then stay
        unconfigured, same off-by-default posture as not setting one at
        all.

    CREDENTIAL FRESHNESS (issue #90): the returned IdentityPresenter
    does NOT freeze the credential found here — it re-reads
    IdentityCredentialCacheFactory on every on_challenge() call (see
    IdentityPresenter's own docstring), so a credential reissued or
    revoked-then-reissued later is picked up live by a presenter built
    once at process startup, no restart required. Only this function's
    existence check above (and the key/DID it resolves) happens once.
    """
    keystore = IdentityKeystoreFactory.build()
    holder_key = keystore.get(agent_id)
    if holder_key is None:
        return None

    cache = IdentityCredentialCacheFactory.build()
    credential = cache.get(agent_id)
    if credential is None:
        return None

    def _refresh_credentials() -> list[NetworkAuthorityCredential] | None:
        current = IdentityCredentialCacheFactory.build().get(agent_id)
        return [current] if current is not None else None

    verification_method_id_resolver = None
    if verification_method_id is None:
        async def _resolve_verification_method_id() -> str | None:
            return await resolve_current_verification_method_id(agent_id)
        verification_method_id_resolver = _resolve_verification_method_id

    holder_did = domain_and_path_to_did(governing_authority_host, "agents", agent_id)
    return IdentityPresenter(
        holder_did=holder_did,
        holder_signing_key=holder_key,
        holder_verification_method_id=verification_method_id or f"{holder_did}#key-1",
        credential_refresh=_refresh_credentials,
        verification_method_id_resolver=verification_method_id_resolver,
    )


def load_delegation_presenter(
    agent_id: str,
    operational_credential_id: str,
    grantor_identity_credential: NetworkAuthorityCredential,
    *,
    governing_authority_host: str,
    verification_method_id: str | None = None,
) -> IdentityPresenter | None:
    """
    Loads an already-received Operational Credential (a delegation)
    as a ready-to-present IdentityPresenter — issue #54's follow-up to
    load_identity_presenter() above, for a Requestor presenting a
    delegated permission instead of its own plain identity.

    verification_method_id: same meaning as load_identity_presenter()'s
    own parameter — omitted (the common case), resolved automatically
    and lazily on first use instead of defaulting to the stale
    "{holder_did}#key-1" (issue #42); see that function's own
    docstring.

    Deliberately does NOT resolve grantor_identity_credential itself —
    the Requestor must already have it (e.g. via
    get_cached_identity_credential(grantor_agent_id) on whichever
    platform issued the delegation). This mirrors
    validate_external_operational_credential's own design (issue #48):
    the Grantor's identity is always a separately-supplied piece of
    data, never auto-resolved by this package, since it isn't part of
    "the Requestor's own identity" — the one thing this function's
    sibling loaders are scoped to.

    Args:
        agent_id: the Requestor's own identifier — same one used to
            bootstrap its identity (its signing key must already be in
            IdentityKeystoreFactory's store).
        operational_credential_id: which cached delegation to present —
            an agent can hold several at once (OperationalCredentialCacheFactory
            is a collection, not a single slot), so the caller must say
            which one; there is no "the" delegation to default to.
        grantor_identity_credential: the Grantor's own NetworkAuthorityCredential
            that issued this delegation — resolved by the caller, not
            here (see above).
        governing_authority_host: the host segment of the Requestor's
            own Governing Authority's did:web.

    Returns:
        None if agent_id has no signing key yet, or no cached
        Operational Credential under operational_credential_id — the
        caller should then fail the same way as if no handler were
        configured at all, rather than present a half-built VP.

    CREDENTIAL FRESHNESS (issue #90): the returned IdentityPresenter
    re-reads OperationalCredentialCacheFactory for
    operational_credential_id on every on_challenge() call, same as
    load_identity_presenter() above — a reissued delegation is picked
    up live, no restart required. `grantor_identity_credential` is NOT
    refreshed (by design, see above: it's the caller's own
    responsibility, never resolved by this package) — if the Grantor's
    own credential is reissued or rotated, the caller must build a new
    presenter with the updated value.
    """
    keystore = IdentityKeystoreFactory.build()
    holder_key = keystore.get(agent_id)
    if holder_key is None:
        return None

    cache = OperationalCredentialCacheFactory.build()
    operational_credential = cache.get(agent_id, operational_credential_id)
    if operational_credential is None:
        return None

    def _refresh_credentials() -> list[OperationalCredential | NetworkAuthorityCredential] | None:
        current = OperationalCredentialCacheFactory.build().get(agent_id, operational_credential_id)
        return [current, grantor_identity_credential] if current is not None else None

    verification_method_id_resolver = None
    if verification_method_id is None:
        async def _resolve_verification_method_id() -> str | None:
            return await resolve_current_verification_method_id(agent_id)
        verification_method_id_resolver = _resolve_verification_method_id

    holder_did = domain_and_path_to_did(governing_authority_host, "agents", agent_id)
    return IdentityPresenter(
        holder_did=holder_did,
        holder_signing_key=holder_key,
        holder_verification_method_id=verification_method_id or f"{holder_did}#key-1",
        credential_refresh=_refresh_credentials,
        verification_method_id_resolver=verification_method_id_resolver,
    )


async def resolve_current_verification_method_id(
    agent_id: str,
    *,
    pg_dsn_env_var: str = "IDENTITY_PG_DSN",
) -> str | None:
    """
    Resolves `agent_id`'s CURRENT verification_method_id from its own
    DID Document (Postgres) — issue #42. Generalizes the pattern first
    written ad hoc for
    samples/server/sofia-admin/server/grantor_agent/tools_delegation.py's
    `_get_delegation_manager()` into a reusable primitive, so every
    other Requestor doesn't have to re-derive it.

    Returns None — never a fallback string — if `pg_dsn_env_var`
    (default "IDENTITY_PG_DSN") is unset, or if `agent_id` has no DID
    Document on record yet; a WARNING is logged in both cases, and the
    caller falls back to the "{holder_did}#key-1" default — correct
    for an agent that has never rotated its key, WRONG (and rejected
    by any verifier using request_presentation_verifier_from_env(),
    which resolves holder keys live, never cached) the moment it has.

    Must be awaited from inside a real, already-running event loop —
    never at plain module-import time, which has none. In practice
    this is called automatically, exactly once per presenter and
    lazily (on the first real `on_challenge()`, which always has a
    loop), by `load_identity_presenter()`/`load_delegation_presenter()`
    via `IdentityPresenter`'s own `verification_method_id_resolver` —
    most callers never need to call this function directly at all. A
    separate top-level function (rather than inlined) only so
    `tools_delegation.py`'s `_get_delegation_manager()` — which has its
    own reasons to resolve this eagerly, before an `IdentityPresenter`
    is even involved — can keep reusing it directly too.
    """
    dsn = os.environ.get(pg_dsn_env_var, "").strip()
    if not dsn:
        logger.warning(
            "%r: %s is not set — cannot resolve this agent's CURRENT "
            "verification_method_id from its DID Document. Falling "
            "back to the '{holder_did}#key-1' default, which is WRONG "
            "if this agent's key has ever been rotated (issue #42).",
            agent_id, pg_dsn_env_var,
        )
        return None

    did_store = PostgresDIDDocumentStore(dsn=dsn)
    document = await did_store.get(agent_id)
    if document is None:
        logger.warning(
            "%r has no DID Document on record (%s=%r) — falling back "
            "to the '{holder_did}#key-1' default verification_method_id, "
            "which is WRONG if this agent's key has ever been rotated "
            "(issue #42).",
            agent_id, pg_dsn_env_var, dsn,
        )
        return None

    return current_verification_method(document).id


def identity_challenge_handler_from_env(
    *,
    agent_id_env_var: str = "IDENTITY_AGENT_ID",
    host_env_var: str = "GOVERNING_AUTHORITY_HOST",
) -> Callable[[str], Union[dict[str, str], Awaitable[dict[str, str]]]] | None:
    """
    One-call wiring for stls-a2a's `identity_challenge_handler`
    (STLSHttpxTransport/ContextualSecureRemoteA2aAgent), entirely driven
    by environment variables — no per-agent boilerplate needed in the
    caller.

    `agent_id_env_var` unset (the default, `IDENTITY_AGENT_ID`) means
    "this process presents no identity" — returns None, same
    off-by-default posture as every other piece of issue #15/#45:
    setting ONE env var is what turns identity presentation on.

    stls-a2a itself never calls this and never imports stls_identity —
    the caller imports stls_identity, calls this, and passes the result
    into stls-a2a's already-generic, duck-typed parameter:

        from stls_identity import identity_challenge_handler_from_env
        sofia_identity_agent = ContextualSecureRemoteA2aAgent(
            ...,
            identity_challenge_handler=identity_challenge_handler_from_env(),
        )

    Raises:
        ValueError: `agent_id_env_var` is set but `host_env_var` isn't —
            a half-configured identity is worse than none, fail loudly
            rather than silently presenting nothing.

    KEY ROTATION (issue #42): called once, synchronously, typically at
    module import time — there is no event loop available here, so
    this cannot resolve this agent's CURRENT verification_method_id
    from its DID Document right away. That resolution instead happens
    automatically and lazily, INSIDE the returned presenter, the first
    time its on_challenge() actually runs (always from inside a real
    async call) — see load_identity_presenter()'s and
    IdentityPresenter's own docstrings. Nothing else needs to resolve
    or wire anything: this function, and every caller of it, stays
    exactly as simple as before this fix. Signing-KEY rotation itself
    (as opposed to the verification_method_id label) still requires a
    process restart, by design — see issue #42's own comment thread
    for why.

    CREDENTIAL FRESHNESS (issue #90): re-read live from the credential
    cache on every single call, same as load_identity_presenter()'s
    own returned presenter (see its docstring) — a credential reissue
    is picked up with no restart either.
    """
    agent_id = os.environ.get(agent_id_env_var, "").strip()
    if not agent_id:
        return None

    host = os.environ.get(host_env_var, "").strip()
    if not host:
        raise ValueError(
            f"{agent_id_env_var}={agent_id!r} is set but {host_env_var} is not — "
            "both are required to resolve this agent's own DID."
        )

    presenter = load_identity_presenter(agent_id, governing_authority_host=host)
    return presenter.on_challenge if presenter else None
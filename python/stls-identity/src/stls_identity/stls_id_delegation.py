"""
stls_identity.delegation
==========================

DelegationManager — lets an agent that already holds a valid
NetworkAuthorityCredential act as a Grantor, issuing scoped
OperationalCredentials to a Requestor agent.

How the depth-1 limit is actually enforced
-------------------------------------------
Not by a counter (a counter can be tampered with, or simply omitted by a
non-compliant implementation on the other side of a federation). It's
enforced structurally, by what DelegationManager requires to construct
one at all:

    to issue an OperationalCredential, the caller must supply the
    Grantor's own, currently-valid NetworkAuthorityCredential.

A Requestor who has only ever received an OperationalCredential has no
NetworkAuthorityCredential of their own — DelegationManager has nothing
to accept from them, so they structurally cannot become a Grantor for
further delegation using that credential. To re-delegate, an agent would
need to separately hold an identity credential issued directly by a
Governing Authority — which makes it a first-class Grantor in its own
right, not a re-delegation of the original grant. There is no code path
in this module that lets an OperationalCredential itself justify issuing
another OperationalCredential.

W185 alignment addition — role check, a SEPARATE gate from depth-1:
    Holding *any* valid NetworkAuthorityCredential used to be sufficient
    to act as Grantor. That conflated "has a legitimate identity" with
    "is authorized to delegate" — two different questions. Now the
    Grantor's own identity credential must also declare the "grantor"
    role (CredentialSubject.roles) before issue_operational_credential()
    will proceed. This is deliberately NOT a separate RoleCredential
    with its own status list (the alternative considered and rejected —
    see the W185 alignment response deck): a coarse role flag on the
    existing identity credential closes the same gap at a fraction of
    the schema/status-list overhead.

Two consequences worth being explicit about:
    - Revoking the Grantor's NetworkAuthorityCredential does NOT
      automatically revoke OperationalCredentials it already issued —
      those are tracked on their own status list. verifier.py's
      verify_delegation_chain() checks both independently, so a revoked
      Grantor identity does make every downstream OperationalCredential
      fail verification going forward, without needing to enumerate and
      revoke each one individually.
    - Each Grantor gets its own status list, namespaced by the Grantor's
      own agent_id (not the Governing Authority's) — see the
      authority_id passed to StatusListManager in the constructor.
"""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Awaitable, Callable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from stls_core.auth import AuditEntry, AuthResult, default_audit_hook
from stls_core.auth.stls_core_auth_manager import AuditHook

from .stls_id_credential_cache import IdentityCredentialCacheFactory
from .stls_id_did import domain_and_path_to_did
from .stls_id_keystore import IdentityKeystoreFactory
from .stls_id_models import (
    CredentialStatus,
    NetworkAuthorityCredential,
    OperationalCredential,
    OperationalCredentialSubject,
)
from .stls_id_presentation import resolve_current_verification_method_id
from .stls_id_signing import sign_credential
from .stls_id_status import StatusListManager
from .stls_id_status_cache import StatusCacheBase, status_cache_key

DEFAULT_OPERATIONAL_VALIDITY = dt.timedelta(days=30)
"""Deliberately shorter than DEFAULT_VALIDITY for identity credentials
(90 days, issuer.py) — an operational grant for a specific task should
not outlive the task by months. Callers can override per-call."""


class DelegationManager:
    """
    One instance per Grantor agent (not per Governing Authority — compare
    with IdentityManager, which is authority-scoped). Constructed with
    the Grantor's own signing key: the same Ed25519 key that key's DID
    Document already advertises, obtained the same way as any other
    agent's — via bootstrap_signing_key() / the identity keystore.

    VERIFICATION METHOD ID AFTER A KEY ROTATION (issue #42): same lazy-
    resolution mechanism as IdentityPresenter (stls_id_presentation.py)
    — pass `verification_method_id_resolver` (a zero-arg async
    callable) to have it resolved HERE, lazily, the first time
    issue_operational_credential() actually runs (always from inside a
    real async call), instead of eagerly at construction time (plain
    module-import time for a long-running Grantor process, no event
    loop available). Resolved once and cached for this manager's whole
    lifetime — load_delegation_manager() below wires this
    automatically whenever the caller omits verification_method_id.
    """

    def __init__(
        self,
        *,
        grantor_did: str,
        grantor_signing_key: Ed25519PrivateKey,
        grantor_verification_method_id: str,
        status_list_manager: StatusListManager,
        status_list_publish_url: str,
        audit_hook: AuditHook | None = None,
        verification_method_id_resolver: Callable[[], Awaitable[str | None]] | None = None,
        status_cache: StatusCacheBase | None = None,
    ):
        self._grantor_did = grantor_did
        self._signing_key = grantor_signing_key
        self._vm_id = grantor_verification_method_id
        self._status = status_list_manager
        self._status_list_url = status_list_publish_url
        self._audit_hook: AuditHook = audit_hook or default_audit_hook()
        self._verification_method_id_resolver = verification_method_id_resolver
        self._verification_method_id_resolved = False
        # Issue #84: same optional active-eviction hook as
        # IdentityManager.revoke() — see that class's own comment.
        self._status_cache = status_cache

    async def issue_operational_credential(
        self,
        *,
        grantor_identity_credential: NetworkAuthorityCredential,
        requestor_did: str,
        requestor_client_id: str,
        scope: dict,
        valid_for: dt.timedelta = DEFAULT_OPERATIONAL_VALIDITY,
    ) -> OperationalCredential:
        """
        Args:
            grantor_identity_credential: the Grantor's OWN, currently-
                valid NetworkAuthorityCredential. The caller is expected
                to have already run Sentinel.verify() on it before
                calling this — DelegationManager checks the validity
                *window* here (cheap, no I/O) as a sanity guard, but
                does NOT re-check revocation status (that needs the
                Governing Authority's status list, which this Grantor-
                scoped manager has no access to by design).
            requestor_did: the agent receiving the delegated permission.
            scope: domain-specific grant, e.g. for eLOA cross-connect:
                {"action": "cross-connect-activate", "facility_code": "MI1",
                 "port_id": "42"}. Opaque to this module — see
                OperationalCredentialSubject's docstring.

        Raises:
            TypeError: if grantor_identity_credential is not actually a
                NetworkAuthorityCredential — this is the runtime half of
                the depth-1 enforcement described in the module
                docstring. Without this check, nothing would stop a
                caller from passing an OperationalCredential whose
                subject happens to match, defeating the structural
                argument by duck typing.
            ValueError: if grantor_identity_credential does not belong
                to this DelegationManager's own Grantor DID, or is
                outside its validity window — both are structural
                requirements for depth-1, not optional checks.
        """
        if not isinstance(grantor_identity_credential, NetworkAuthorityCredential):
            raise TypeError(
                "grantor_identity_credential must be a NetworkAuthorityCredential "
                f"(got {type(grantor_identity_credential).__name__}) — an "
                "OperationalCredential cannot itself justify issuing another "
                "OperationalCredential, that is precisely the depth-1 limit"
            )

        if grantor_identity_credential.credential_subject.id != self._grantor_did:
            raise ValueError(
                "grantor_identity_credential does not belong to this Grantor "
                f"(credential subject={grantor_identity_credential.credential_subject.id!r}, "
                f"expected={self._grantor_did!r})"
            )

        if "grantor" not in grantor_identity_credential.credential_subject.roles:
            raise ValueError(
                "grantor_identity_credential does not declare the 'grantor' role "
                f"(roles={grantor_identity_credential.credential_subject.roles!r}) — "
                "holding a valid identity is not, by itself, authorization to "
                "delegate. This is the W185 alignment fix: knowing who signed is "
                "not the same as being authorized to issue THIS kind of grant."
            )

        now = dt.datetime.now(dt.timezone.utc)
        if now < grantor_identity_credential.valid_from or (
            grantor_identity_credential.valid_until is not None
            and now > grantor_identity_credential.valid_until
        ):
            raise ValueError(
                "grantor_identity_credential is outside its validity window — "
                "a Grantor cannot delegate on an expired identity credential"
            )

        if self._verification_method_id_resolver is not None and not self._verification_method_id_resolved:
            resolved = await self._verification_method_id_resolver()
            if resolved is not None:
                self._vm_id = resolved
            self._verification_method_id_resolved = True

        status_index = await self._status.allocate_index()

        credential = OperationalCredential(
            id=f"urn:uuid:{uuid.uuid4()}",
            issuer=self._grantor_did,
            valid_from=now,
            valid_until=now + valid_for,
            credential_subject=OperationalCredentialSubject(
                id=requestor_did,
                client_id=requestor_client_id,
                scope=scope,
            ),
            credential_status=CredentialStatus(
                id=f"{self._status_list_url}#{status_index}",
                status_list_index=status_index,
                status_list_credential=self._status_list_url,
            ),
        )

        signed = self._sign(credential)

        await self._audit_hook(AuditEntry(
            timestamp=now,
            key_id=credential.id,
            client_id=requestor_client_id,
            endpoint="stls-identity:delegate",
            result=AuthResult.OK,
        ))
        return signed

    async def revoke(self, credential: OperationalCredential) -> None:
        await self._status.revoke(credential.credential_status.status_list_index)
        if self._status_cache is not None:
            await self._status_cache.evict(status_cache_key(
                credential.credential_status.status_list_credential,
                credential.credential_status.status_list_index,
            ))

        await self._audit_hook(AuditEntry(
            timestamp=dt.datetime.now(dt.timezone.utc),
            key_id=credential.id,
            client_id=credential.credential_subject.client_id,
            endpoint="stls-identity:delegate-revoke",
            result=AuthResult.REVOKED,
        ))

    # -- signing -----------------------------------------------------
    # Was a deliberate, small duplication of IdentityManager._sign() in
    # issuer.py, kept rather than a premature shared abstraction, until
    # a third signer appeared (StatusListCredential, issue #113) —
    # extracted at that point into stls_id_signing.sign_credential(),
    # which this now just delegates to.

    def _sign(self, credential: OperationalCredential) -> OperationalCredential:
        return sign_credential(
            credential, signing_key=self._signing_key, verification_method_id=self._vm_id,
        )


def load_delegation_manager(
    agent_id: str,
    *,
    governing_authority_host: str,
    status_list_manager: StatusListManager,
    status_list_publish_url: str,
    audit_hook: AuditHook | None = None,
    verification_method_id: str | None = None,
    status_cache: StatusCacheBase | None = None,
) -> DelegationManager | None:
    """
    Loads an already-bootstrapped-and-issued agent's own identity as a
    ready-to-use DelegationManager — mirrors
    stls_id_presentation.load_identity_presenter() exactly (same two
    stores, same resolution), except it returns something that can
    ACT as a Grantor rather than something that can PRESENT an
    identity. Written for a real Grantor agent (issue #51) that needs
    to build its own DelegationManager at startup, the same way the
    sofia-admin coordinator already loads its own IdentityPresenter.

    status_list_manager/status_list_publish_url are NOT resolved here
    — they're shared platform infrastructure (which Redis/HTTP
    endpoint publishes revocations), not part of "my own identity",
    so the caller passes them in exactly as it would to
    DelegationManager's own constructor.

    Args:
        agent_id: the Grantor's own identifier — same one passed to
            bootstrap_agent_identity()/issue_identity_credential_for_agent(roles=["grantor"])
            when it was provisioned.
        governing_authority_host: the host segment of the Governing
            Authority's own did:web — used to recompute this agent's
            DID locally (domain_and_path_to_did() is a pure function,
            no I/O).
        verification_method_id: the CURRENT verification method id to
            sign delegations with, if the caller already knows it.
            Omitted (the common case): resolved automatically and
            lazily instead, the first time the returned manager's
            issue_operational_credential() actually runs (see
            DelegationManager's own docstring and
            resolve_current_verification_method_id()) — correct even
            right after this Grantor's key has been rotated, as long
            as IDENTITY_PG_DSN is configured; degrades gracefully
            (with a logged warning) to the "{holder_did}#key-1"
            default otherwise, identical to this function's old
            behavior.
        status_cache: issue #84 — forwarded verbatim to
            DelegationManager's own `status_cache` constructor
            argument, see its docstring. None (default) means
            revoke() on the returned manager won't evict anything.

    Returns:
        None if the agent has no signing key yet, no cached credential
        yet, or its cached credential doesn't declare the "grantor"
        role — the caller should then refuse to start up as a Grantor
        rather than silently accept delegation requests it has no
        standing to issue.
    """
    keystore = IdentityKeystoreFactory.build()
    holder_key = keystore.get(agent_id)
    if holder_key is None:
        return None

    cache = IdentityCredentialCacheFactory.build()
    credential = cache.get(agent_id)
    if credential is None:
        return None
    if "grantor" not in credential.credential_subject.roles:
        return None

    verification_method_id_resolver = None
    if verification_method_id is None:
        async def _resolve_verification_method_id() -> str | None:
            return await resolve_current_verification_method_id(agent_id)
        verification_method_id_resolver = _resolve_verification_method_id

    holder_did = domain_and_path_to_did(governing_authority_host, "agents", agent_id)
    return DelegationManager(
        grantor_did=holder_did,
        grantor_signing_key=holder_key,
        grantor_verification_method_id=verification_method_id or f"{holder_did}#key-1",
        status_list_manager=status_list_manager,
        status_list_publish_url=status_list_publish_url,
        audit_hook=audit_hook,
        verification_method_id_resolver=verification_method_id_resolver,
        status_cache=status_cache,
    )
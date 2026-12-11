"""
Verifiable Presentation — end-to-end.

Covers:
    - identity presentation (una sola credenziale) e delegated
      presentation (Operational + Identity Credential del Grantor)
    - il binding holder: solo chi controlla la chiave del holder può
      firmare una presentazione valida
    - protezione replay via challenge
    - tamper check sul contenuto della presentazione
    - protezione strutturale su proof_purpose sbagliato
    - unpack_presentation con forme non valide
    - il flusso completo, end-to-end, con IdentityManager + DelegationManager
      reali (stesso scenario "Sparkle Grantor autorizza un agente di B"
      usato nel deck)
"""

import base64
import datetime as dt
import json
import uuid

import pytest

from stls_identity import (
    CredentialVerificationError,
    DelegationManager,
    IdentityManager,
    IdentityPresenter,
    InMemoryIdentityKeystore,
    PRESENTATION_HEADER,
    Sentinel,
    VerifiablePresentation,
    attach_identity_presentation_header,
    bootstrap_signing_key,
    build_did_document,
    build_verifiable_presentation,
)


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


class _Scenario:
    """Authority Sparkle -> Grantor 099 (Sparkle) -> Requestor 042 (B),
    stesso scenario usato per gli esempi nel deck."""

    async def setup(self):
        self.keystore = InMemoryIdentityKeystore()

        self.authority_did = "did:web:sofia.sparkle.example.com"
        self.authority_key, self.authority_pub, _ = bootstrap_signing_key(
            "sparkle-governing-authority", self.keystore
        )
        self.authority_vm_id = f"{self.authority_did}#key-1"

        self.grantor_key, self.grantor_pub, _ = bootstrap_signing_key(
            "sparkle-agent-099", self.keystore
        )
        self.grantor_doc = build_did_document(
            host="sofia.sparkle.example.com", agent_path_segments=["agents", "099"],
            governing_authority_did=self.authority_did, signing_public_key=self.grantor_pub,
        )
        self.grantor_vm_id = f"{self.grantor_doc.id}#key-1"

        self.requestor_key, self.requestor_pub, _ = bootstrap_signing_key("b-agent-042", self.keystore)
        self.requestor_doc = build_did_document(
            host="b.example.com", agent_path_segments=["agents", "042"],
            governing_authority_did="did:web:b.example.com", signing_public_key=self.requestor_pub,
        )
        self.requestor_vm_id = f"{self.requestor_doc.id}#key-1"

        self.issuer = IdentityManager(
            governing_authority_did=self.authority_did, signing_key=self.authority_key,
            signing_verification_method_id=self.authority_vm_id,
            status_list_manager=_InMemoryStatusListManager(),
            status_list_publish_url="https://sofia.sparkle.example.com/identity/status-list",
            audit_hook=_noop_audit_hook,
        )
        self.grantor_identity_credential = await self.issuer.issue_identity_credential(
            agent_did=self.grantor_doc.id, client_id="sparkle-agent-099",
            roles=["grantor"],
        )

        self.delegation = DelegationManager(
            grantor_did=self.grantor_doc.id, grantor_signing_key=self.grantor_key,
            grantor_verification_method_id=self.grantor_vm_id,
            status_list_manager=_InMemoryStatusListManager(),
            status_list_publish_url="https://sofia.sparkle.example.com/agents/099/status-list",
            audit_hook=_noop_audit_hook,
        )
        self.operational_credential = await self.delegation.issue_operational_credential(
            grantor_identity_credential=self.grantor_identity_credential,
            requestor_did=self.requestor_doc.id, requestor_client_id="b-agent-042",
            scope={"action": "invoke-workflow", "resource": "sparkle-agent-007"},
        )

        self.sentinel = Sentinel(trusted_issuer_keys={
            self.authority_vm_id: self.authority_pub,
            self.grantor_vm_id: self.grantor_pub,
            self.requestor_vm_id: self.requestor_pub,  # per verificare il proof della VP (holder)
        })
        return self


async def _scenario() -> _Scenario:
    return await _Scenario().setup()


# ---------------------------------------------------------------------------
# Identity presentation — una sola credenziale
# ---------------------------------------------------------------------------

async def test_identity_presentation_roundtrip():
    s = await _scenario()
    challenge = str(uuid.uuid4())

    vp = build_verifiable_presentation(
        holder_did=s.grantor_doc.id,
        holder_signing_key=s.grantor_key,
        holder_verification_method_id=s.grantor_vm_id,
        credentials=[s.grantor_identity_credential],
        challenge=challenge,
    )

    assert vp.holder == s.grantor_doc.id
    assert vp.proof.proof_purpose == "authentication"

    await s.sentinel.verify_presentation_proof(vp, expected_challenge=challenge)
    (identity,) = Sentinel.unpack_presentation(vp)
    assert identity is s.grantor_identity_credential or identity.id == s.grantor_identity_credential.id

    now = dt.datetime.now(dt.timezone.utc)
    await s.sentinel.verify(identity, status_bitstring_fetch_time=now, is_revoked=False)


# ---------------------------------------------------------------------------
# Delegated presentation — Operational + Identity Credential del Grantor
# ---------------------------------------------------------------------------

async def test_delegated_presentation_roundtrip_and_full_chain():
    s = await _scenario()
    challenge = str(uuid.uuid4())

    # Il Requestor (042) presenta le proprie credenziali nell'ordine che vuole
    vp = build_verifiable_presentation(
        holder_did=s.requestor_doc.id,
        holder_signing_key=s.requestor_key,
        holder_verification_method_id=s.requestor_vm_id,
        credentials=[s.grantor_identity_credential, s.operational_credential],  # ordine "sbagliato" apposta
        challenge=challenge,
    )

    await s.sentinel.verify_presentation_proof(vp, expected_challenge=challenge)
    operational, identity = Sentinel.unpack_presentation(vp)

    # unpack_presentation deve restituire l'ordine corretto indipendentemente
    # da come il Requestor le ha messe nella lista
    assert operational.id == s.operational_credential.id
    assert identity.id == s.grantor_identity_credential.id

    now = dt.datetime.now(dt.timezone.utc)
    await s.sentinel.verify_delegation_chain(
        operational,
        grantor_identity_credential=identity,
        grantor_identity_fetch_time=now, grantor_identity_is_revoked=False,
        operational_fetch_time=now, operational_is_revoked=False,
    )


# ---------------------------------------------------------------------------
# Holder binding — solo chi ha la chiave del holder può firmare
# ---------------------------------------------------------------------------

async def test_presentation_signed_by_wrong_key_fails_verification():
    s = await _scenario()
    challenge = str(uuid.uuid4())

    # Il Requestor dichiara di essere 099 (il Grantor) ma firma con la
    # propria chiave (042) — furto di identità nella presentazione.
    vp = build_verifiable_presentation(
        holder_did=s.grantor_doc.id,             # dichiara di essere il Grantor...
        holder_signing_key=s.requestor_key,       # ...ma firma con la chiave sbagliata
        holder_verification_method_id=s.grantor_vm_id,
        credentials=[s.grantor_identity_credential],
        challenge=challenge,
    )

    with pytest.raises(CredentialVerificationError, match="signature"):
        await s.sentinel.verify_presentation_proof(vp, expected_challenge=challenge)


async def test_presentation_from_unknown_holder_is_rejected():
    s = await _scenario()
    challenge = str(uuid.uuid4())

    unknown_key, unknown_pub, _ = bootstrap_signing_key("mystery-agent", s.keystore)
    vp = build_verifiable_presentation(
        holder_did="did:web:unknown.example.com:agents:999",
        holder_signing_key=unknown_key,
        holder_verification_method_id="did:web:unknown.example.com:agents:999#key-1",
        credentials=[s.grantor_identity_credential],
        challenge=challenge,
    )

    with pytest.raises(CredentialVerificationError, match="unknown or untrusted"):
        await s.sentinel.verify_presentation_proof(vp, expected_challenge=challenge)


# ---------------------------------------------------------------------------
# Holder/credential-subject binding — issue #98
#
# verify_presentation_proof() only proved that SOME trusted key signed the
# presentation. Before this fix it never checked that the signer, the
# declared `holder`, and the presented credential's subject all agree —
# any registered agent could attach another agent's validly-issued
# credential (credentials are signed public attestations, not secrets)
# and be treated as that other agent.
# ---------------------------------------------------------------------------

async def test_presentation_holder_not_matching_signer_is_rejected():
    """Agent B (Requestor 042) builds a presentation signed with its OWN
    key/verification_method, but claims `holder` = Agent A (the Grantor,
    099) and attaches A's genuinely-issued credential. Signature verifies
    fine (B really signed with B's own key) — but holder != signer's own
    DID, which is exactly the substitution issue #98 describes."""
    s = await _scenario()
    challenge = str(uuid.uuid4())

    vp = build_verifiable_presentation(
        holder_did=s.grantor_doc.id,               # claims to be the Grantor...
        holder_signing_key=s.requestor_key,         # ...but signs as the Requestor
        holder_verification_method_id=s.requestor_vm_id,  # ...with its OWN real vm
        credentials=[s.grantor_identity_credential],      # ...and the Grantor's real credential
        challenge=challenge,
    )

    with pytest.raises(CredentialVerificationError, match="does not match the key that signed"):
        await s.sentinel.verify_presentation_proof(vp, expected_challenge=challenge)


async def test_presentation_holder_not_matching_credential_subject_is_rejected():
    """Same exploit, other half: B sets `holder` to its OWN DID (so it
    matches the signer), but still attaches A's credential as the single
    identity credential — holder matches the signer, but not the
    credential's subject."""
    s = await _scenario()
    challenge = str(uuid.uuid4())

    vp = build_verifiable_presentation(
        holder_did=s.requestor_doc.id,              # consistent with the signer...
        holder_signing_key=s.requestor_key,
        holder_verification_method_id=s.requestor_vm_id,
        credentials=[s.grantor_identity_credential],  # ...but this is A's credential, not B's
        challenge=challenge,
    )

    with pytest.raises(CredentialVerificationError, match="does not match the presented credential"):
        await s.sentinel.verify_presentation_proof(vp, expected_challenge=challenge)


async def test_delegation_presentation_holder_must_match_operational_subject_not_grantor():
    """The legitimate delegation shape bundles the Grantor's OWN identity
    credential (different subject, by design) alongside the
    OperationalCredential — the fix must bind `holder` to the
    OperationalCredential's subject specifically, not reject the whole
    presentation just because the Grantor's subject differs."""
    s = await _scenario()
    challenge = str(uuid.uuid4())

    vp = build_verifiable_presentation(
        holder_did=s.requestor_doc.id,
        holder_signing_key=s.requestor_key,
        holder_verification_method_id=s.requestor_vm_id,
        credentials=[s.grantor_identity_credential, s.operational_credential],
        challenge=challenge,
    )

    # Must NOT raise — this is the legitimate case the fix must preserve.
    await s.sentinel.verify_presentation_proof(vp, expected_challenge=challenge)

    # But a third party (e.g. the Grantor itself) can't reuse the
    # OperationalCredential it issued by claiming to be its own holder.
    forged = build_verifiable_presentation(
        holder_did=s.grantor_doc.id,
        holder_signing_key=s.grantor_key,
        holder_verification_method_id=s.grantor_vm_id,
        credentials=[s.grantor_identity_credential, s.operational_credential],
        challenge=challenge,
    )
    with pytest.raises(CredentialVerificationError, match="does not match the presented credential"):
        await s.sentinel.verify_presentation_proof(forged, expected_challenge=challenge)


# ---------------------------------------------------------------------------
# Replay protection — il challenge deve corrispondere esattamente
# ---------------------------------------------------------------------------

async def test_presentation_replay_with_stale_challenge_is_rejected():
    s = await _scenario()
    original_challenge = str(uuid.uuid4())

    vp = build_verifiable_presentation(
        holder_did=s.grantor_doc.id, holder_signing_key=s.grantor_key,
        holder_verification_method_id=s.grantor_vm_id,
        credentials=[s.grantor_identity_credential], challenge=original_challenge,
    )

    # Un attacker cattura questa VP e prova a riusarla su una richiesta
    # successiva, che ha emesso un challenge diverso.
    new_challenge = str(uuid.uuid4())
    with pytest.raises(CredentialVerificationError, match="replay"):
        await s.sentinel.verify_presentation_proof(vp, expected_challenge=new_challenge)


async def test_presentation_replay_cannot_be_salvaged_by_forging_the_challenge_field():
    """
    Regression for a real bug found while building issue #15 gap #1:
    challenge must be covered by the signature (build_verifiable_presentation
    now signs over proof-minus-proofValue, not just {holder,
    verifiableCredential}), or a captured VP's proof.challenge could be
    overwritten in place to match a NEW expected challenge — no private
    key needed, since the signature bytes alone wouldn't change. Distinct
    from test_presentation_replay_with_stale_challenge_is_rejected above,
    which never mutates the captured VP.
    """
    s = await _scenario()
    original_challenge = str(uuid.uuid4())

    vp = build_verifiable_presentation(
        holder_did=s.grantor_doc.id, holder_signing_key=s.grantor_key,
        holder_verification_method_id=s.grantor_vm_id,
        credentials=[s.grantor_identity_credential], challenge=original_challenge,
    )

    # Attacker captures vp, overwrites ONLY proof.challenge — no key access.
    new_challenge = str(uuid.uuid4())
    vp.proof.challenge = new_challenge

    with pytest.raises(CredentialVerificationError, match="signature"):
        await s.sentinel.verify_presentation_proof(vp, expected_challenge=new_challenge)


# ---------------------------------------------------------------------------
# Tamper check — modificare il contenuto dopo la firma deve invalidarla
# ---------------------------------------------------------------------------

async def test_tampering_with_credential_list_after_signing_is_detected():
    s = await _scenario()
    challenge = str(uuid.uuid4())

    vp = build_verifiable_presentation(
        holder_did=s.requestor_doc.id, holder_signing_key=s.requestor_key,
        holder_verification_method_id=s.requestor_vm_id,
        credentials=[s.operational_credential, s.grantor_identity_credential],
        challenge=challenge,
    )

    # Un attacker prova a scambiare la Operational Credential con una a
    # scope più ampio, lasciando intatta la firma della presentazione.
    tampered = vp.model_copy(deep=True)
    tampered.verifiable_credential[0].credential_subject.scope["resource"] = "admin-panel"

    with pytest.raises(CredentialVerificationError, match="signature"):
        await s.sentinel.verify_presentation_proof(tampered, expected_challenge=challenge)


# ---------------------------------------------------------------------------
# proof_purpose sbagliato — protezione strutturale, non solo di convenzione
# ---------------------------------------------------------------------------

async def test_presentation_with_wrong_proof_purpose_is_rejected():
    s = await _scenario()
    challenge = str(uuid.uuid4())

    vp = build_verifiable_presentation(
        holder_did=s.grantor_doc.id, holder_signing_key=s.grantor_key,
        holder_verification_method_id=s.grantor_vm_id,
        credentials=[s.grantor_identity_credential], challenge=challenge,
    )

    # Simula un'implementazione non conforme che manda un proof di tipo
    # "assertionMethod" (quello di una credenziale) invece che
    # "authentication" (quello di una presentazione). Il modello Pydantic
    # non lo permetterebbe in costruzione normale (Literal) — qui bypassiamo
    # con un'assegnazione diretta per simulare un payload esterno malformato.
    vp.proof.proof_purpose = "assertionMethod"

    with pytest.raises(CredentialVerificationError, match="wrong purpose"):
        await s.sentinel.verify_presentation_proof(vp, expected_challenge=challenge)


# ---------------------------------------------------------------------------
# unpack_presentation — forme non valide
# ---------------------------------------------------------------------------

async def test_unpack_presentation_rejects_two_identity_credentials():
    s = await _scenario()
    other_key, other_pub, _ = bootstrap_signing_key("another-agent", s.keystore)
    other_doc = build_did_document(
        host="sofia.sparkle.example.com", agent_path_segments=["agents", "123"],
        governing_authority_did=s.authority_did, signing_public_key=other_pub,
    )
    other_identity = await s.issuer.issue_identity_credential(
        agent_did=other_doc.id, client_id="agent-123",
    )

    vp = build_verifiable_presentation(
        holder_did=s.grantor_doc.id, holder_signing_key=s.grantor_key,
        holder_verification_method_id=s.grantor_vm_id,
        credentials=[s.grantor_identity_credential, other_identity],
        challenge=str(uuid.uuid4()),
    )

    with pytest.raises(CredentialVerificationError, match="does not match a known shape"):
        Sentinel.unpack_presentation(vp)


async def test_unpack_presentation_rejects_empty_list():
    with pytest.raises(Exception):
        # una VerifiablePresentation senza credenziali non è nemmeno
        # costruibile in modo sensato per questo flusso — il builder non
        # impedisce esplicitamente la lista vuota, ma unpack_presentation
        # deve comunque rifiutarla invece di restituire qualcosa di ambiguo.
        vp = VerifiablePresentation(holder="did:web:example.com:agents:1", verifiable_credential=[])
        Sentinel.unpack_presentation(vp)


# ---------------------------------------------------------------------------
# Wire helpers (issue #15 gap #1) — attach_identity_presentation_header()
# and IdentityPresenter, the client-side counterpart of
# RequestPresentationVerifier (test_request_verifier.py)
# ---------------------------------------------------------------------------

async def test_attach_identity_presentation_header_roundtrips():
    s = await _scenario()
    challenge = str(uuid.uuid4())
    vp = build_verifiable_presentation(
        holder_did=s.grantor_doc.id, holder_signing_key=s.grantor_key,
        holder_verification_method_id=s.grantor_vm_id,
        credentials=[s.grantor_identity_credential], challenge=challenge,
    )

    headers = attach_identity_presentation_header(vp)
    assert list(headers.keys()) == [PRESENTATION_HEADER]

    decoded = VerifiablePresentation.model_validate(
        json.loads(base64.b64decode(headers[PRESENTATION_HEADER]))
    )
    assert decoded == vp
    # and it must still verify — the round-trip through JSON/base64
    # mustn't lose anything the signature covers.
    await s.sentinel.verify_presentation_proof(decoded, expected_challenge=challenge)


async def test_identity_presenter_on_challenge_produces_a_fresh_header_each_time():
    s = await _scenario()
    presenter = IdentityPresenter(
        holder_did=s.grantor_doc.id, holder_signing_key=s.grantor_key,
        holder_verification_method_id=s.grantor_vm_id,
        credentials=[s.grantor_identity_credential],
    )

    challenge_1 = str(uuid.uuid4())
    challenge_2 = str(uuid.uuid4())
    headers_1 = await presenter.on_challenge(challenge_1)
    headers_2 = await presenter.on_challenge(challenge_2)

    assert headers_1[PRESENTATION_HEADER] != headers_2[PRESENTATION_HEADER]

    for headers, challenge in ((headers_1, challenge_1), (headers_2, challenge_2)):
        decoded = VerifiablePresentation.model_validate(
            json.loads(base64.b64decode(headers[PRESENTATION_HEADER]))
        )
        await s.sentinel.verify_presentation_proof(decoded, expected_challenge=challenge)

    # a header signed for challenge_1 must NOT verify against challenge_2
    # (this is exactly the forged-challenge regression above, from the
    # other direction: swapping in a mismatched header/challenge pair
    # rather than mutating one in place).
    decoded_1 = VerifiablePresentation.model_validate(
        json.loads(base64.b64decode(headers_1[PRESENTATION_HEADER]))
    )
    with pytest.raises(CredentialVerificationError):
        await s.sentinel.verify_presentation_proof(decoded_1, expected_challenge=challenge_2)


# ---------------------------------------------------------------------------
# IdentityPresenter credential freshness (issue #90)
# ---------------------------------------------------------------------------

def test_identity_presenter_requires_credentials_or_refresh():
    """Neither credentials nor credential_refresh given — there would be
    nothing to sign over, this must fail at construction, not on the
    first on_challenge() call."""
    keystore = InMemoryIdentityKeystore()
    signing_key, _, _ = bootstrap_signing_key("x", keystore)
    with pytest.raises(ValueError, match="credentials or credential_refresh"):
        IdentityPresenter(
            holder_did="did:web:x.example:agents:x",
            holder_signing_key=signing_key,
            holder_verification_method_id="did:web:x.example:agents:x#key-1",
        )


async def test_identity_presenter_credential_refresh_is_re_invoked_on_every_challenge():
    """The whole point of issue #90's fix: a presenter built ONCE (as
    happens at module-import time for agent_coordinator.py's
    _identity_challenge_handler) must still reflect a credential that
    changes LATER — never freezing it like a plain `credentials=[...]`
    snapshot would."""
    s = await _scenario()
    calls = []

    def _refresh():
        calls.append(None)
        # First call presents the original credential, every call after
        # that presents a "reissued" one — simulating identity_manager
        # overwriting the credential cache between two live challenges,
        # with no presenter rebuild in between.
        if len(calls) == 1:
            return [s.grantor_identity_credential]
        reissued = s.grantor_identity_credential.model_copy(deep=True)
        reissued.id = "urn:uuid:reissued"
        return [reissued]

    presenter = IdentityPresenter(
        holder_did=s.grantor_doc.id, holder_signing_key=s.grantor_key,
        holder_verification_method_id=s.grantor_vm_id,
        credential_refresh=_refresh,
    )

    headers_1 = await presenter.on_challenge(str(uuid.uuid4()))
    headers_2 = await presenter.on_challenge(str(uuid.uuid4()))

    (vp1_credential,) = Sentinel.unpack_presentation(
        VerifiablePresentation.model_validate(json.loads(base64.b64decode(headers_1[PRESENTATION_HEADER])))
    )
    (vp2_credential,) = Sentinel.unpack_presentation(
        VerifiablePresentation.model_validate(json.loads(base64.b64decode(headers_2[PRESENTATION_HEADER])))
    )
    assert vp1_credential.id == s.grantor_identity_credential.id
    assert vp2_credential.id == "urn:uuid:reissued"
    assert len(calls) == 2  # refreshed on EVERY call, not just the first


async def test_identity_presenter_raises_when_refresh_finds_nothing():
    """A credential revoked with nothing reissued yet — must fail
    loudly rather than silently presenting an empty/stale VP."""
    s = await _scenario()
    presenter = IdentityPresenter(
        holder_did=s.grantor_doc.id, holder_signing_key=s.grantor_key,
        holder_verification_method_id=s.grantor_vm_id,
        credential_refresh=lambda: None,
    )
    with pytest.raises(RuntimeError, match="no identity credential available"):
        await presenter.on_challenge(str(uuid.uuid4()))


# ---------------------------------------------------------------------------
# IdentityPresenter verification_method_id lazy resolution (issue #42)
# ---------------------------------------------------------------------------

async def test_identity_presenter_resolves_verification_method_id_lazily_once():
    """verification_method_id_resolver is awaited on the FIRST
    on_challenge() call (never at construction — there is no event
    loop there) and then cached: re-resolving via Postgres on every
    single outbound A2A call would be wasteful, since the signing KEY
    itself stays fixed for the whole process lifetime regardless."""
    s = await _scenario()
    calls = []

    async def _resolver():
        calls.append(None)
        return f"{s.grantor_doc.id}#key-2"

    presenter = IdentityPresenter(
        holder_did=s.grantor_doc.id, holder_signing_key=s.grantor_key,
        holder_verification_method_id=s.grantor_vm_id,
        credentials=[s.grantor_identity_credential],
        verification_method_id_resolver=_resolver,
    )

    headers_1 = await presenter.on_challenge(str(uuid.uuid4()))
    vp1 = VerifiablePresentation.model_validate(
        json.loads(base64.b64decode(headers_1[PRESENTATION_HEADER]))
    )
    assert vp1.proof.verification_method == f"{s.grantor_doc.id}#key-2"

    headers_2 = await presenter.on_challenge(str(uuid.uuid4()))
    vp2 = VerifiablePresentation.model_validate(
        json.loads(base64.b64decode(headers_2[PRESENTATION_HEADER]))
    )
    assert vp2.proof.verification_method == f"{s.grantor_doc.id}#key-2"
    assert len(calls) == 1  # resolved once, not on every challenge


async def test_identity_presenter_falls_back_to_default_when_resolver_returns_none():
    """resolver unconfigured/unavailable (e.g. IDENTITY_PG_DSN unset) —
    must degrade to the original holder_verification_method_id, not
    crash or sign with a None verification method."""
    s = await _scenario()

    async def _resolver():
        return None

    presenter = IdentityPresenter(
        holder_did=s.grantor_doc.id, holder_signing_key=s.grantor_key,
        holder_verification_method_id=s.grantor_vm_id,
        credentials=[s.grantor_identity_credential],
        verification_method_id_resolver=_resolver,
    )

    headers = await presenter.on_challenge(str(uuid.uuid4()))
    vp = VerifiablePresentation.model_validate(
        json.loads(base64.b64decode(headers[PRESENTATION_HEADER]))
    )
    assert vp.proof.verification_method == s.grantor_vm_id
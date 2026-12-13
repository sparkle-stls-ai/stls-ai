"""
stls_id_signing.py — the shared sign_credential()/verify_credential_signature()
primitive extracted (issue #113) from what used to be two byte-identical
copies in stls_id_issuer.py/stls_id_delegation.py.

Exercises it directly against StatusListCredential (the "third signer"
that triggered the extraction) and against NetworkAuthorityCredential,
to confirm it is genuinely generic rather than accidentally coupled to
one credential shape.
"""

import datetime as dt

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from stls_identity import (
    CredentialStatus,
    CredentialSubject,
    NetworkAuthorityCredential,
    StatusListCredential,
    sign_credential,
    verify_credential_signature,
)

VM_ID = "did:web:ga.example#key-1"


def _status_list_credential() -> StatusListCredential:
    return StatusListCredential(
        id="https://ga.example/status-list",
        issuer="did:web:ga.example",
        valid_from=dt.datetime.now(dt.timezone.utc),
        encoded_list="H4sIAAAAAAAA_2NgAAAAAAA=",
    )


def _identity_credential() -> NetworkAuthorityCredential:
    return NetworkAuthorityCredential(
        id="urn:uuid:1",
        issuer="did:web:ga.example",
        valid_from=dt.datetime.now(dt.timezone.utc),
        credential_subject=CredentialSubject(id="did:web:agent", client_id="c1"),
        credential_status=CredentialStatus(
            id="https://ga.example/status-list#0",
            status_list_index=0,
            status_list_credential="https://ga.example/status-list",
        ),
    )


def test_sign_then_verify_status_list_credential_roundtrips():
    """The "third signer" this module was extracted for (issue #113):
    StatusListCredential is NOT a VerifiableCredential subclass, just a
    plain BaseModel with its own `proof` field — confirms
    sign_credential()/verify_credential_signature() work on it via
    duck typing, not inheritance."""
    key = Ed25519PrivateKey.generate()
    credential = sign_credential(
        _status_list_credential(), signing_key=key, verification_method_id=VM_ID,
    )

    assert credential.proof is not None
    assert credential.proof.verification_method == VM_ID
    assert verify_credential_signature(credential, key.public_key())


def test_sign_then_verify_identity_credential_roundtrips():
    """Same primitive, a genuine VerifiableCredential subclass this
    time — confirms generality in both directions."""
    key = Ed25519PrivateKey.generate()
    credential = sign_credential(
        _identity_credential(), signing_key=key, verification_method_id=VM_ID,
    )
    assert verify_credential_signature(credential, key.public_key())


def test_verify_fails_with_wrong_key():
    key = Ed25519PrivateKey.generate()
    wrong_key = Ed25519PrivateKey.generate()
    credential = sign_credential(
        _status_list_credential(), signing_key=key, verification_method_id=VM_ID,
    )
    assert not verify_credential_signature(credential, wrong_key.public_key())


def test_verify_fails_after_tampering():
    """The signature covers the whole payload (minus `proof`) — changing
    ANY field after signing, not just an obvious one, must invalidate
    it."""
    key = Ed25519PrivateKey.generate()
    credential = sign_credential(
        _status_list_credential(), signing_key=key, verification_method_id=VM_ID,
    )
    credential.encoded_list = "dGFtcGVyZWQ="
    assert not verify_credential_signature(credential, key.public_key())


def test_verify_fails_on_unsigned_credential():
    assert not verify_credential_signature(_status_list_credential(), Ed25519PrivateKey.generate().public_key())


def test_verify_fails_on_malformed_proof_value():
    """A garbled/non-multibase proof_value must be rejected, not raise
    — this primitive is used directly against externally-fetched data
    (fetch_status_bit()'s key_resolver path), which must fail closed
    on garbage input rather than crash the caller."""
    key = Ed25519PrivateKey.generate()
    credential = sign_credential(
        _status_list_credential(), signing_key=key, verification_method_id=VM_ID,
    )
    credential.proof.proof_value = "z" + "!!!not-valid-base58!!!"
    assert not verify_credential_signature(credential, key.public_key())

"""
stls_identity.signing
=======================

The single shared implementation of the RFC 8785 (JCS) canonicalize +
Ed25519 sign/verify + base58btc 'z'-encode dance for CREDENTIAL signing
(as opposed to PRESENTATION signing, a structurally different shape —
see stls_id_presentation.py's own build_verifiable_presentation(), which
stays separate). Mirrors node/stls-identity/src/signing.ts's
signCredentialPayload()/verifyCredentialSignature() — those were already
written as free functions generic over any payload shape; this module
brings Python to the same place.

Extracted (issue #113) from what used to be two byte-identical copies:
IdentityManager._sign() (issuer.py) and DelegationManager._sign()
(delegation.py) — the latter's own docstring already named this exact
extraction as the trigger ("extract to a common helper if a third
signer appears"). StatusListCredential signing is that third signer:
neither _sign() actually depended on its declared parameter type
(NetworkAuthorityCredential / OperationalCredential) beyond calling
generic BaseModel methods (model_dump, and now model_copy for the
verify side), so both already worked correctly on any Pydantic model
with a `proof: CredentialProof | None` field via plain duck typing —
this module just gives that a name and a single implementation instead
of two.

Deliberately factored into ONE module rather than left duplicated: this
exact byte-level dance is the single highest cross-language-
compatibility risk in the whole port — one implementation here means
there is only one place that can get the shape wrong, instead of
several independently-written copies that could each individually look
right while silently disagreeing with the Node side (or with each
other).
"""

from __future__ import annotations

import datetime as dt
from typing import TypeVar

import base58
import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import BaseModel

from .stls_id_models import CredentialProof

__all__ = [
    "SignableCredential",
    "sign_credential_payload",
    "sign_credential",
    "verify_credential_signature",
]


class SignableCredential(BaseModel):
    """Structural marker, not a real base class to inherit from — every
    concrete credential model (NetworkAuthorityCredential,
    OperationalCredential, StatusListCredential) independently declares
    its own `proof: CredentialProof | None = None` field (Pydantic has
    no mixin-via-protocol for this); sign_credential()/
    verify_credential_signature() below accept any of them via a
    TypeVar bound to plain BaseModel, since all they actually need is
    model_dump()/model_copy(), not a shared ancestor. This class exists
    purely to give that TypeVar a documented name."""


_T = TypeVar("_T", bound=BaseModel)


def sign_credential_payload(payload_without_proof: dict, signing_key: Ed25519PrivateKey) -> str:
    """
    Canonicalizes `payload_without_proof` (RFC 8785 / JCS — see
    CredentialProof's own docstring for why a real JCS implementation
    matters here, not a `json.dumps(sort_keys=True)` approximation) and
    signs it with `signing_key`. Returns the multibase ('z' + base58btc)
    encoded signature, ready to go into a freshly-built
    CredentialProof.proof_value.

    `payload_without_proof` must NOT contain a `proof` key at all (not
    `{"proof": null}` — entirely absent), mirroring
    `model_dump(exclude_none=True)`'s behavior on a credential whose
    `proof` is still None at signing time.
    """
    canonical = rfc8785.dumps(payload_without_proof)
    signature = signing_key.sign(canonical)
    return "z" + base58.b58encode(signature).decode("ascii")


def sign_credential(
    credential: _T, *, signing_key: Ed25519PrivateKey, verification_method_id: str,
) -> _T:
    """
    Signs `credential` in place (and returns it, for chaining) — the
    single implementation IdentityManager._sign()/DelegationManager._sign()
    now both delegate to, and the one StatusListCredential signing
    (issue #113) uses too. Works on any Pydantic model that declares a
    `proof: CredentialProof | None` field; nothing here is specific to
    any one credential type.
    """
    payload = credential.model_dump(mode="json", by_alias=True, exclude_none=True)
    proof_value = sign_credential_payload(payload, signing_key)
    credential.proof = CredentialProof(  # type: ignore[attr-defined]
        created=dt.datetime.now(dt.timezone.utc),
        verification_method=verification_method_id,
        proof_value=proof_value,
    )
    return credential


def verify_credential_signature(credential: BaseModel, public_key: Ed25519PublicKey) -> bool:
    """
    Boolean signature check — the inverse of sign_credential(), and the
    primitive both Sentinel.verify_signature() (stls_id_verifier.py) and
    fetch_status_list_credential() (stls_id_status.py, issue #113)
    build on. Returns False on any failure (missing proof, unknown
    shape, bad signature) rather than raising — callers that need a
    specific error message for logs/audit wrap this and raise their own
    exception on False, same division of responsibility
    Sentinel.verify_signature() already has today.

    `credential` must have a `proof` attribute (any of
    NetworkAuthorityCredential, OperationalCredential,
    StatusListCredential qualify structurally) — a plain AttributeError
    on a model with no such field at all is a caller bug, not a
    verification failure, so it is deliberately NOT caught here.
    """
    proof: CredentialProof | None = credential.proof  # type: ignore[attr-defined]
    if proof is None:
        return False

    unsigned = credential.model_copy(update={"proof": None})
    payload = unsigned.model_dump(mode="json", by_alias=True, exclude_none=True)
    # Must match sign_credential()'s canonicalization byte-for-byte.
    canonical = rfc8785.dumps(payload)

    try:
        signature = base58.b58decode(proof.proof_value[1:])  # strip 'z' multibase prefix
        public_key.verify(signature, canonical)
        return True
    except (InvalidSignature, ValueError, IndexError):
        return False

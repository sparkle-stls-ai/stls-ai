"""
stls_core_handshake_identity.py
--------------------------------
Long-term handshake identity (issue #99): a server authentication
factor bound into the PQC handshake transcript, closing the active-MITM
gap the ephemeral-session-derived HMAC proof (compute_handshake_proof())
cannot close — that proof is keyed from the very session_key a MITM
running two independent handshakes (one per side) would itself derive
honestly, so it proves nothing about which party the client is really
talking to.

Pluggable, same shape as KeySessionProvider: stls-core defines the
interface and a minimal default implementation (static pinned keys,
same spirit as SSH host-key pinning), not a full trust-registry lookup
— that needs stls-identity's DID/VC infrastructure, which depends on
stls-core and therefore cannot be depended on back from here without a
cycle. A richer HandshakeIdentityVerifier backed by a trust registry
can be written in stls-identity and injected here later, with no wire
format change.

Signature scheme: hybrid Ed25519 + ML-DSA-65, mirroring the handshake's
own hybrid X25519 + ML-KEM-768 KEM (same rationale: breaking one
algorithm alone must not be enough). Ed25519 via `cryptography`
(already a dependency); ML-DSA-65 via liboqs (already a dependency for
the KEM, optional `[pqc]` extra).

Rollout posture: both signing (server) and verification (client) are
no-ops unless their respective env vars are set — upgrading the code
alone changes nothing. STLS_HANDSHAKE_IDENTITY_REQUIRED governs whether
a handshake WITHOUT a valid signature is still accepted (default,
"false", for a safe rolling upgrade) or rejected outright ("true" —
flip this only once every peer in the deployment has been upgraded).
"""

from __future__ import annotations

import base64
import logging
import os
from abc import ABC, abstractmethod
from typing import Optional

from .stls_core_constants import (
    ENV_HANDSHAKE_IDENTITY_REQUIRED,
    ENV_HANDSHAKE_SIGNING_KEY_ED25519,
    ENV_HANDSHAKE_SIGNING_KEY_MLDSA,
    ENV_HANDSHAKE_TRUSTED_KEY_ED25519,
    ENV_HANDSHAKE_TRUSTED_KEY_MLDSA,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# ML-DSA-65 algorithm name resolution (mirrors _mlkem_alg_name() in
# providers/stls_core_providers_pqc.py)
# ---------------------------------------------------------------------------

_MLDSA_CANDIDATES: tuple[str, ...] = ("ML-DSA-65", "Dilithium3")
_MLDSA_ALG_CACHE: Optional[str] = None


def _mldsa_alg_name() -> str:
    """
    Returns the ML-DSA-65 name supported by this version of liboqs.

    Tries "ML-DSA-65" (liboqs >= 0.10, post NIST standardization) then
    "Dilithium3" (liboqs < 0.10, pre-standard name, same security
    level). Memoized to avoid repeated probing.
    """
    global _MLDSA_ALG_CACHE
    if _MLDSA_ALG_CACHE is not None:
        return _MLDSA_ALG_CACHE

    import oqs
    for candidate in _MLDSA_CANDIDATES:
        try:
            sig = oqs.Signature(candidate)
            sig.free()
            _MLDSA_ALG_CACHE = candidate
            logger.debug("[handshake-identity] ML-DSA algorithm selected: %s", candidate)
            return candidate
        except Exception:
            pass

    raise RuntimeError(
        f"No ML-DSA-65 algorithm available in liboqs. "
        f"Tried: {list(_MLDSA_CANDIDATES)}. "
        f"Check the liboqs-python installation."
    )


# ---------------------------------------------------------------------------
# Ed25519 primitives
# ---------------------------------------------------------------------------

def ed25519_generate_keypair() -> tuple[bytes, bytes]:
    """Returns (private_key_bytes, public_key_bytes), 32 raw bytes each."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import (
        Encoding, PublicFormat, PrivateFormat, NoEncryption,
    )

    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_bytes = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    pub_bytes = pub.public_bytes(Encoding.Raw, PublicFormat.Raw)
    return priv_bytes, pub_bytes


def ed25519_sign(private_key_bytes: bytes, message: bytes) -> bytes:
    """Signs `message` with a raw 32-byte Ed25519 private key."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    priv = Ed25519PrivateKey.from_private_bytes(private_key_bytes)
    return priv.sign(message)


def ed25519_verify(public_key_bytes: bytes, message: bytes, signature: bytes) -> bool:
    """Verifies an Ed25519 signature against a raw 32-byte public key. Never raises — returns False on any malformed input or mismatch."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        pub = Ed25519PublicKey.from_public_bytes(public_key_bytes)
        pub.verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


# ---------------------------------------------------------------------------
# ML-DSA-65 primitives
# ---------------------------------------------------------------------------

def mldsa_generate_keypair() -> tuple[bytes, bytes]:
    """Returns (public_key_bytes, secret_key_bytes) — same (pub, sk) order convention as mlkem_generate_keypair()."""
    import oqs
    alg = _mldsa_alg_name()
    sig = oqs.Signature(alg)
    try:
        public_key = sig.generate_keypair()
        secret_key = sig.export_secret_key()
    finally:
        sig.free()
    return public_key, secret_key


def mldsa_sign(secret_key_bytes: bytes, message: bytes) -> bytes:
    """Signs `message` with an ML-DSA-65 secret key."""
    import oqs
    alg = _mldsa_alg_name()
    sig = oqs.Signature(alg, secret_key=secret_key_bytes)
    try:
        return sig.sign(message)
    finally:
        sig.free()


def mldsa_verify(public_key_bytes: bytes, message: bytes, signature: bytes) -> bool:
    """Verifies an ML-DSA-65 signature against a public key. Never raises — returns False on any malformed input or mismatch."""
    import oqs
    alg = _mldsa_alg_name()
    sig = oqs.Signature(alg)
    try:
        return bool(sig.verify(message, signature, public_key_bytes))
    except Exception:
        return False
    finally:
        sig.free()


# ---------------------------------------------------------------------------
# Transcript builder
# ---------------------------------------------------------------------------

def build_handshake_identity_transcript(
    *,
    session_id: str,
    kid: str,
    protocol: str,
    encryption: str,
    hmac_algorithm: str,
    key_derivation: str,
    nonce: bytes,
    server_x25519_public_key: bytes,
    mlkem_ciphertext: bytes,
) -> bytes:
    """
    Self-delimiting (length-prefixed) transcript the long-term identity
    signature covers.

    Unlike compute_handshake_proof()'s HMAC transcript — which can
    safely omit server_x25519_public_key/mlkem_ciphertext, since
    tampering with either already desyncs the session_key the proof
    itself is keyed with, see that function's docstring — THIS
    transcript MUST include both.

    Why: the threat model for #99 is a full two-sided MITM, not passive
    tampering. An attacker impersonating the server to the client can
    run its OWN perfectly valid KEM exchange directly with the client —
    no cryptographic forgery needed there at all — the only thing it
    lacks is the server's long-term private signing key. If the
    signature didn't cover the KEM output fields, the attacker could
    take a response the real server genuinely signed for an unrelated,
    legitimate exchange, strip out the real server_x25519_public_key/
    mlkem_ciphertext, splice in its OWN freshly-generated ones, and
    relay that — still carrying a technically-valid signature, since
    those fields were never covered — defeating the whole point of
    #99. Covering the KEM output closes that splice: a signature over
    this transcript can only ever be valid for the exact KEM exchange
    the server actually performed.
    """
    buf = bytearray()
    for field in (session_id, kid, protocol, encryption, hmac_algorithm, key_derivation):
        field_b = field.encode("utf-8")
        buf += len(field_b).to_bytes(2, "big")
        buf += field_b
    for raw in (nonce, server_x25519_public_key, mlkem_ciphertext):
        buf += len(raw).to_bytes(2, "big")
        buf += raw
    return bytes(buf)


# ---------------------------------------------------------------------------
# Pluggable signer / verifier interface
# ---------------------------------------------------------------------------

class HandshakeIdentitySigner(ABC):
    """Server-side: signs a handshake transcript with a long-term identity key."""

    @abstractmethod
    def sign(self, transcript: bytes) -> dict[str, str]:
        """
        Returns base64-encoded signatures keyed by algorithm name, e.g.
        {"ed25519": "...", "mldsa65": "..."}. Only algorithms this
        signer actually holds a key for appear in the result.
        """
        ...


class HandshakeIdentityVerifier(ABC):
    """Client-side: verifies a handshake transcript's signature(s) against a long-term identity key."""

    @abstractmethod
    def verify(self, transcript: bytes, signatures: dict[str, str]) -> bool:
        """
        True only if every algorithm this verifier is configured for has
        a matching, valid entry in `signatures` — a missing or invalid
        entry for ANY configured algorithm is a failure, not a partial
        pass. See StaticPinnedKeyVerifier for why.
        """
        ...


class StaticPinnedKeySigner(HandshakeIdentitySigner):
    """
    Signs with whichever of Ed25519/ML-DSA-65 private keys are
    configured — both, if both are, for the hybrid guarantee.
    """

    def __init__(
        self,
        ed25519_private_key: Optional[bytes] = None,
        mldsa_secret_key: Optional[bytes] = None,
    ) -> None:
        if ed25519_private_key is None and mldsa_secret_key is None:
            raise ValueError(
                "StaticPinnedKeySigner needs at least one of "
                "ed25519_private_key or mldsa_secret_key"
            )
        self._ed25519_private_key = ed25519_private_key
        self._mldsa_secret_key = mldsa_secret_key

    def sign(self, transcript: bytes) -> dict[str, str]:
        signatures: dict[str, str] = {}
        if self._ed25519_private_key is not None:
            signatures["ed25519"] = base64.b64encode(
                ed25519_sign(self._ed25519_private_key, transcript)
            ).decode("utf-8")
        if self._mldsa_secret_key is not None:
            signatures["mldsa65"] = base64.b64encode(
                mldsa_sign(self._mldsa_secret_key, transcript)
            ).decode("utf-8")
        return signatures

    @classmethod
    def from_env(cls) -> Optional["StaticPinnedKeySigner"]:
        """Returns None (no signing) if neither signing-key env var is set."""
        ed_raw = os.environ.get(ENV_HANDSHAKE_SIGNING_KEY_ED25519)
        ml_raw = os.environ.get(ENV_HANDSHAKE_SIGNING_KEY_MLDSA)
        if not ed_raw and not ml_raw:
            return None
        return cls(
            ed25519_private_key=base64.b64decode(ed_raw) if ed_raw else None,
            mldsa_secret_key=base64.b64decode(ml_raw) if ml_raw else None,
        )


class StaticPinnedKeyVerifier(HandshakeIdentityVerifier):
    """
    Verifies against statically pinned public keys — same spirit as SSH
    host-key pinning, per issue #99's own remediation note.

    If BOTH keys are configured, BOTH signatures must verify: this is
    deliberately stricter than "at least one passes", which would let
    an attacker who had broken just ONE of the two algorithms forge a
    valid-looking handshake — defeating the hybrid guarantee.
    """

    def __init__(
        self,
        ed25519_public_key: Optional[bytes] = None,
        mldsa_public_key: Optional[bytes] = None,
    ) -> None:
        if ed25519_public_key is None and mldsa_public_key is None:
            raise ValueError(
                "StaticPinnedKeyVerifier needs at least one of "
                "ed25519_public_key or mldsa_public_key"
            )
        self._ed25519_public_key = ed25519_public_key
        self._mldsa_public_key = mldsa_public_key

    def verify(self, transcript: bytes, signatures: dict[str, str]) -> bool:
        if self._ed25519_public_key is not None:
            sig_b64 = signatures.get("ed25519")
            if not sig_b64 or not self._safe_verify(
                ed25519_verify, self._ed25519_public_key, transcript, sig_b64
            ):
                return False
        if self._mldsa_public_key is not None:
            sig_b64 = signatures.get("mldsa65")
            if not sig_b64 or not self._safe_verify(
                mldsa_verify, self._mldsa_public_key, transcript, sig_b64
            ):
                return False
        return True

    @staticmethod
    def _safe_verify(verify_fn, public_key: bytes, transcript: bytes, sig_b64: str) -> bool:
        try:
            signature = base64.b64decode(sig_b64, validate=True)
        except Exception:
            return False
        return verify_fn(public_key, transcript, signature)

    @classmethod
    def from_env(cls) -> Optional["StaticPinnedKeyVerifier"]:
        """Returns None (no verification) if neither trusted-key env var is set."""
        ed_raw = os.environ.get(ENV_HANDSHAKE_TRUSTED_KEY_ED25519)
        ml_raw = os.environ.get(ENV_HANDSHAKE_TRUSTED_KEY_MLDSA)
        if not ed_raw and not ml_raw:
            return None
        return cls(
            ed25519_public_key=base64.b64decode(ed_raw) if ed_raw else None,
            mldsa_public_key=base64.b64decode(ml_raw) if ml_raw else None,
        )


def handshake_identity_required() -> bool:
    """True if STLS_HANDSHAKE_IDENTITY_REQUIRED=true — see its docstring in stls_core_constants.py for the rollout posture this governs."""
    return os.environ.get(ENV_HANDSHAKE_IDENTITY_REQUIRED, "false").strip().lower() == "true"

"""
test_stls_core_handshake_identity.py
-------------------------------------
Unit test per stls_core_handshake_identity.py (issue #99).

Copertura:
  I01-I04 — Ed25519 primitives: roundtrip, tamper detection, bad key/sig
  I05-I08 — ML-DSA-65 primitives (richiede liboqs): idem
  I09-I10 — build_handshake_identity_transcript: determinismo, sensibilità
            a ciascun campo (incluso il KEM output — il punto di #99)
  I11-I15 — StaticPinnedKeySigner: ValueError se nessuna chiave, firma solo
            con gli algoritmi configurati, from_env()
  I16-I21 — StaticPinnedKeyVerifier: ValueError se nessuna chiave, richiede
            TUTTE le firme configurate (ibrido stretto), tamper detection,
            from_env()
  I22-I23 — handshake_identity_required(): default false, letto da env
"""

import base64
import os

import pytest

from stls_core.stls_core_handshake_identity import (
    HandshakeIdentitySigner,
    HandshakeIdentityVerifier,
    StaticPinnedKeySigner,
    StaticPinnedKeyVerifier,
    build_handshake_identity_transcript,
    ed25519_generate_keypair,
    ed25519_sign,
    ed25519_verify,
    handshake_identity_required,
)
from stls_core.stls_core_constants import (
    ENV_HANDSHAKE_IDENTITY_REQUIRED,
    ENV_HANDSHAKE_SIGNING_KEY_ED25519,
    ENV_HANDSHAKE_SIGNING_KEY_MLDSA,
    ENV_HANDSHAKE_TRUSTED_KEY_ED25519,
    ENV_HANDSHAKE_TRUSTED_KEY_MLDSA,
)

liboqs_available = False
_liboqs_skip_reason = "liboqs-python not installed — uv pip install -e '.[pqc]'"
try:
    import oqs  # noqa: F401
    liboqs_available = True
except ImportError:
    pass
except (AttributeError, OSError) as _e:
    _liboqs_skip_reason = f"liboqs-python incompatible with the system C library ({_e})"

requires_liboqs = pytest.mark.skipif(not liboqs_available, reason=_liboqs_skip_reason)

if liboqs_available:
    from stls_core.stls_core_handshake_identity import mldsa_generate_keypair, mldsa_sign, mldsa_verify


def _transcript(**overrides) -> bytes:
    fields = dict(
        session_id="sid-1",
        kid="kid-1",
        protocol="2.0",
        encryption="AES-256-GCM",
        hmac_algorithm="HMAC-SHA256",
        key_derivation="HKDF-SHA256+X25519+ML-KEM-768",
        nonce=b"0123456789abcdef",
        server_x25519_public_key=os.urandom(32),
        mlkem_ciphertext=os.urandom(128),
    )
    fields.update(overrides)
    return build_handshake_identity_transcript(**fields)


# ---------------------------------------------------------------------------
# I01-I04 — Ed25519 primitives
# ---------------------------------------------------------------------------

def test_I01_ed25519_roundtrip() -> None:
    priv, pub = ed25519_generate_keypair()
    msg = b"stls-handshake-identity-test"
    sig = ed25519_sign(priv, msg)
    assert ed25519_verify(pub, msg, sig)


def test_I02_ed25519_tampered_message_fails() -> None:
    priv, pub = ed25519_generate_keypair()
    sig = ed25519_sign(priv, b"original")
    assert not ed25519_verify(pub, b"tampered", sig)


def test_I03_ed25519_wrong_key_fails() -> None:
    priv, _ = ed25519_generate_keypair()
    _, other_pub = ed25519_generate_keypair()
    sig = ed25519_sign(priv, b"msg")
    assert not ed25519_verify(other_pub, b"msg", sig)


def test_I04_ed25519_malformed_signature_returns_false_not_raise() -> None:
    _, pub = ed25519_generate_keypair()
    assert ed25519_verify(pub, b"msg", b"not-a-real-signature") is False


# ---------------------------------------------------------------------------
# I05-I08 — ML-DSA-65 primitives
# ---------------------------------------------------------------------------

@requires_liboqs
def test_I05_mldsa_roundtrip() -> None:
    pub, sk = mldsa_generate_keypair()
    msg = b"stls-handshake-identity-test"
    sig = mldsa_sign(sk, msg)
    assert mldsa_verify(pub, msg, sig)


@requires_liboqs
def test_I06_mldsa_tampered_message_fails() -> None:
    pub, sk = mldsa_generate_keypair()
    sig = mldsa_sign(sk, b"original")
    assert not mldsa_verify(pub, b"tampered", sig)


@requires_liboqs
def test_I07_mldsa_wrong_key_fails() -> None:
    _, sk = mldsa_generate_keypair()
    other_pub, _ = mldsa_generate_keypair()
    sig = mldsa_sign(sk, b"msg")
    assert not mldsa_verify(other_pub, b"msg", sig)


@requires_liboqs
def test_I08_mldsa_malformed_signature_returns_false_not_raise() -> None:
    pub, _ = mldsa_generate_keypair()
    assert mldsa_verify(pub, b"msg", b"garbage") is False


# ---------------------------------------------------------------------------
# I09-I10 — transcript builder
# ---------------------------------------------------------------------------

def test_I09_transcript_deterministic() -> None:
    kwargs = dict(
        session_id="sid", kid="kid", protocol="2.0",
        encryption="AES-256-GCM", hmac_algorithm="HMAC-SHA256",
        key_derivation="HKDF", nonce=b"n" * 16,
        server_x25519_public_key=b"x" * 32, mlkem_ciphertext=b"c" * 64,
    )
    assert build_handshake_identity_transcript(**kwargs) == build_handshake_identity_transcript(**kwargs)


@pytest.mark.parametrize("field,new_value", [
    ("session_id", "different-sid"),
    ("kid", "different-kid"),
    ("protocol", "1.0"),
    ("server_x25519_public_key", os.urandom(32)),  # the splice-attack field (#99)
    ("mlkem_ciphertext", os.urandom(128)),          # the splice-attack field (#99)
])
def test_I10_transcript_sensitive_to_every_field(field, new_value) -> None:
    baseline = _transcript()
    altered = _transcript(**{field: new_value})
    assert baseline != altered


# ---------------------------------------------------------------------------
# I11-I15 — StaticPinnedKeySigner
# ---------------------------------------------------------------------------

def test_I11_signer_requires_at_least_one_key() -> None:
    with pytest.raises(ValueError):
        StaticPinnedKeySigner()


def test_I12_signer_ed25519_only() -> None:
    priv, pub = ed25519_generate_keypair()
    signer = StaticPinnedKeySigner(ed25519_private_key=priv)
    transcript = _transcript()
    sigs = signer.sign(transcript)
    assert set(sigs.keys()) == {"ed25519"}
    assert ed25519_verify(pub, transcript, base64.b64decode(sigs["ed25519"]))


@requires_liboqs
def test_I13_signer_hybrid_both_algorithms() -> None:
    ed_priv, _ = ed25519_generate_keypair()
    _, mldsa_sk = mldsa_generate_keypair()
    signer = StaticPinnedKeySigner(ed25519_private_key=ed_priv, mldsa_secret_key=mldsa_sk)
    sigs = signer.sign(_transcript())
    assert set(sigs.keys()) == {"ed25519", "mldsa65"}


def test_I14_signer_from_env_none_when_unset(monkeypatch) -> None:
    monkeypatch.delenv(ENV_HANDSHAKE_SIGNING_KEY_ED25519, raising=False)
    monkeypatch.delenv(ENV_HANDSHAKE_SIGNING_KEY_MLDSA, raising=False)
    assert StaticPinnedKeySigner.from_env() is None


def test_I15_signer_from_env_reads_ed25519(monkeypatch) -> None:
    priv, pub = ed25519_generate_keypair()
    monkeypatch.setenv(ENV_HANDSHAKE_SIGNING_KEY_ED25519, base64.b64encode(priv).decode())
    monkeypatch.delenv(ENV_HANDSHAKE_SIGNING_KEY_MLDSA, raising=False)
    signer = StaticPinnedKeySigner.from_env()
    assert signer is not None
    transcript = _transcript()
    sigs = signer.sign(transcript)
    assert ed25519_verify(pub, transcript, base64.b64decode(sigs["ed25519"]))


# ---------------------------------------------------------------------------
# I16-I21 — StaticPinnedKeyVerifier
# ---------------------------------------------------------------------------

def test_I16_verifier_requires_at_least_one_key() -> None:
    with pytest.raises(ValueError):
        StaticPinnedKeyVerifier()


def test_I17_verifier_ed25519_only_accepts_valid_signature() -> None:
    priv, pub = ed25519_generate_keypair()
    signer = StaticPinnedKeySigner(ed25519_private_key=priv)
    verifier = StaticPinnedKeyVerifier(ed25519_public_key=pub)
    transcript = _transcript()
    assert verifier.verify(transcript, signer.sign(transcript))


def test_I18_verifier_rejects_tampered_transcript() -> None:
    priv, pub = ed25519_generate_keypair()
    signer = StaticPinnedKeySigner(ed25519_private_key=priv)
    verifier = StaticPinnedKeyVerifier(ed25519_public_key=pub)
    sigs = signer.sign(_transcript())
    assert not verifier.verify(_transcript(session_id="different"), sigs)


def test_I19_verifier_rejects_missing_signature_key() -> None:
    priv, pub = ed25519_generate_keypair()
    signer = StaticPinnedKeySigner(ed25519_private_key=priv)
    verifier = StaticPinnedKeyVerifier(ed25519_public_key=pub)
    transcript = _transcript()
    sigs = signer.sign(transcript)
    del sigs["ed25519"]
    assert not verifier.verify(transcript, sigs)


@requires_liboqs
def test_I20_verifier_hybrid_strict_one_missing_fails() -> None:
    """Both keys configured: dropping EITHER signature must fail verification (hybrid strictness)."""
    ed_priv, ed_pub = ed25519_generate_keypair()
    mldsa_pub, mldsa_sk = mldsa_generate_keypair()
    signer = StaticPinnedKeySigner(ed25519_private_key=ed_priv, mldsa_secret_key=mldsa_sk)
    verifier = StaticPinnedKeyVerifier(ed25519_public_key=ed_pub, mldsa_public_key=mldsa_pub)
    transcript = _transcript()
    sigs = signer.sign(transcript)
    assert verifier.verify(transcript, dict(sigs))  # both present → passes

    sigs_missing_mldsa = dict(sigs)
    del sigs_missing_mldsa["mldsa65"]
    assert not verifier.verify(transcript, sigs_missing_mldsa)

    sigs_missing_ed = dict(sigs)
    del sigs_missing_ed["ed25519"]
    assert not verifier.verify(transcript, sigs_missing_ed)


def test_I21_verifier_from_env_roundtrip(monkeypatch) -> None:
    priv, pub = ed25519_generate_keypair()
    monkeypatch.setenv(ENV_HANDSHAKE_TRUSTED_KEY_ED25519, base64.b64encode(pub).decode())
    monkeypatch.delenv(ENV_HANDSHAKE_TRUSTED_KEY_MLDSA, raising=False)
    verifier = StaticPinnedKeyVerifier.from_env()
    assert verifier is not None
    signer = StaticPinnedKeySigner(ed25519_private_key=priv)
    transcript = _transcript()
    assert verifier.verify(transcript, signer.sign(transcript))


# ---------------------------------------------------------------------------
# I22-I23 — handshake_identity_required()
# ---------------------------------------------------------------------------

def test_I22_identity_required_defaults_false(monkeypatch) -> None:
    monkeypatch.delenv(ENV_HANDSHAKE_IDENTITY_REQUIRED, raising=False)
    assert handshake_identity_required() is False


def test_I23_identity_required_reads_env(monkeypatch) -> None:
    monkeypatch.setenv(ENV_HANDSHAKE_IDENTITY_REQUIRED, "true")
    assert handshake_identity_required() is True
    monkeypatch.setenv(ENV_HANDSHAKE_IDENTITY_REQUIRED, "false")
    assert handshake_identity_required() is False

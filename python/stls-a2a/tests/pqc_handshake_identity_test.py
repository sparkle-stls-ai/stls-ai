"""
pqc_handshake_identity_test.py
--------------------------------
Confirms create_pqc_a2a_transport() (stls_a2a_integration.py) — which
re-implements the PQC client handshake independently of stls-core's
perform_pqc_client_handshake(), rather than calling it — got the SAME
issue #99 (long-term identity verification) and #106 (version
negotiation) treatment that function already has. This is the path
ContextualSecureRemoteA2aAgent/SecureSessionManager and
sofia-client-secure's secure_transport.py both actually use; neither
calls perform_pqc_client_handshake() directly.

No real network: httpx.MockTransport with a handler that runs a
complete, real PQC handshake server-side (same primitives
perform_pqc_handshake() itself uses), mirroring stls-core's own
tests/test_stls_core_client_handshake_identity.py.

Copertura:
  T01 — no identity_verifier, server signs nothing → transport created
  T02 — identity_verifier configured, server signs correctly → succeeds
  T03 — identity_verifier configured, server signs nothing → RuntimeError
  T04 — identity_verifier configured, signature doesn't match pinned key → RuntimeError
  T05 — STLS_HANDSHAKE_IDENTITY_REQUIRED=true, no identity_verifier → RuntimeError
"""

import base64

import httpx
import pytest

pytest.importorskip("oqs", reason="liboqs-python not installed in this environment (optional [pqc] extra)")

from stls_a2a.stls_a2a_integration import create_pqc_a2a_transport
from stls_core.stls_core_handshake_pqc import PQCHandshakeRequest, PQCHandshakeResponse
from stls_core.stls_core_handshake_identity import (
    StaticPinnedKeySigner,
    StaticPinnedKeyVerifier,
    build_handshake_identity_transcript,
    ed25519_generate_keypair,
)
from stls_core.stls_core_crypto import compute_handshake_proof
from stls_core.providers.stls_core_providers_pqc import mlkem_encap, x25519_exchange, x25519_generate_keypair, derive_hybrid_key

_RealAsyncClient = httpx.AsyncClient  # captured before any test monkeypatches httpx.AsyncClient


def _server_handler(signer=None):
    """Sync httpx.MockTransport handler running a genuine PQC handshake server-side — see stls-core's own test_stls_core_client_handshake_identity.py for why this stays sync rather than calling perform_pqc_handshake()."""

    def handler(request: httpx.Request) -> httpx.Response:
        req = PQCHandshakeRequest.model_validate_json(request.content)
        nonce = base64.b64decode(req.nonce)
        client_x25519_pub = base64.b64decode(req.x25519_public_key)
        client_mlkem_pub = base64.b64decode(req.mlkem_public_key)

        server_priv, server_pub = x25519_generate_keypair()
        x25519_secret = x25519_exchange(server_priv, client_x25519_pub)
        mlkem_ct, mlkem_secret = mlkem_encap(client_mlkem_pub)
        session_key = derive_hybrid_key(x25519_secret=x25519_secret, mlkem_secret=mlkem_secret, nonce=nonce)

        resp = PQCHandshakeResponse(
            session_id="11111111-1111-1111-1111-111111111111",
            kid="22222222-2222-2222-2222-222222222222",
            proof="",
            server_x25519_public_key=base64.b64encode(server_pub).decode(),
            mlkem_ciphertext=base64.b64encode(mlkem_ct).decode(),
            protocol="2.0",
        )
        proof_bytes = compute_handshake_proof(
            session_key, resp.session_id, resp.kid, resp.protocol,
            resp.encryption, resp.hmac, resp.key_derivation, nonce,
        )
        resp.proof = base64.b64encode(proof_bytes).decode()

        if signer is not None:
            transcript = build_handshake_identity_transcript(
                session_id=resp.session_id, kid=resp.kid, protocol=resp.protocol,
                encryption=resp.encryption, hmac_algorithm=resp.hmac,
                key_derivation=resp.key_derivation, nonce=nonce,
                server_x25519_public_key=server_pub, mlkem_ciphertext=mlkem_ct,
            )
            resp.identity_signatures = signer.sign(transcript)

        return httpx.Response(200, json=resp.model_dump())

    return handler


def _mock_client(handler) -> httpx.AsyncClient:
    return _RealAsyncClient(transport=httpx.MockTransport(handler))


async def test_T01_no_verifier_no_signer_succeeds(monkeypatch):
    monkeypatch.delenv("STLS_HANDSHAKE_IDENTITY_TRUSTED_KEY_ED25519", raising=False)
    monkeypatch.delenv("STLS_HANDSHAKE_IDENTITY_TRUSTED_KEY_MLDSA", raising=False)
    async with _mock_client(_server_handler(signer=None)) as client:
        adapter = await create_pqc_a2a_transport("http://agent.test", client_id="test-client", httpx_client=client)
    assert adapter.session_id


async def test_T02_verifier_from_env_and_matching_signer_succeeds(monkeypatch):
    priv, pub = ed25519_generate_keypair()
    signer = StaticPinnedKeySigner(ed25519_private_key=priv)
    monkeypatch.setenv("STLS_HANDSHAKE_IDENTITY_TRUSTED_KEY_ED25519", base64.b64encode(pub).decode())
    monkeypatch.delenv("STLS_HANDSHAKE_IDENTITY_TRUSTED_KEY_MLDSA", raising=False)
    async with _mock_client(_server_handler(signer=signer)) as client:
        adapter = await create_pqc_a2a_transport("http://agent.test", client_id="test-client", httpx_client=client)
    assert adapter.session_id


async def test_T03_verifier_from_env_server_signs_nothing_fails(monkeypatch):
    _, pub = ed25519_generate_keypair()
    monkeypatch.setenv("STLS_HANDSHAKE_IDENTITY_TRUSTED_KEY_ED25519", base64.b64encode(pub).decode())
    monkeypatch.delenv("STLS_HANDSHAKE_IDENTITY_TRUSTED_KEY_MLDSA", raising=False)
    async with _mock_client(_server_handler(signer=None)) as client:
        with pytest.raises(RuntimeError, match="identity signature"):
            await create_pqc_a2a_transport("http://agent.test", client_id="test-client", httpx_client=client)


async def test_T04_signature_not_matching_pinned_key_fails(monkeypatch):
    priv, _ = ed25519_generate_keypair()
    _, other_pub = ed25519_generate_keypair()  # pinned key differs from the one the server actually signed with
    signer = StaticPinnedKeySigner(ed25519_private_key=priv)
    monkeypatch.setenv("STLS_HANDSHAKE_IDENTITY_TRUSTED_KEY_ED25519", base64.b64encode(other_pub).decode())
    monkeypatch.delenv("STLS_HANDSHAKE_IDENTITY_TRUSTED_KEY_MLDSA", raising=False)
    async with _mock_client(_server_handler(signer=signer)) as client:
        with pytest.raises(RuntimeError, match="identity signature"):
            await create_pqc_a2a_transport("http://agent.test", client_id="test-client", httpx_client=client)


async def test_T05_required_without_verifier_configured_fails(monkeypatch):
    monkeypatch.delenv("STLS_HANDSHAKE_IDENTITY_TRUSTED_KEY_ED25519", raising=False)
    monkeypatch.delenv("STLS_HANDSHAKE_IDENTITY_TRUSTED_KEY_MLDSA", raising=False)
    monkeypatch.setenv("STLS_HANDSHAKE_IDENTITY_REQUIRED", "true")
    async with _mock_client(_server_handler(signer=None)) as client:
        with pytest.raises(RuntimeError, match="STLS_HANDSHAKE_IDENTITY_REQUIRED"):
            await create_pqc_a2a_transport("http://agent.test", client_id="test-client", httpx_client=client)

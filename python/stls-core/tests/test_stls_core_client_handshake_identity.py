"""
test_stls_core_client_handshake_identity.py
---------------------------------------------
Client-side coverage for issues #99/#106 in perform_pqc_client_handshake()
(stls_core_client_handshake.py) — the counterpart to
TestHandshakeIdentityAndVersionNegotiation in test_pqc.py, which covers
the server side (perform_pqc_handshake()).

No real network: httpx.MockTransport with a handler that runs a complete,
real PQC handshake server-side (same primitives perform_pqc_handshake()
itself uses) so the client derives a genuine, matching session_key —
unlike test_stls_core_client_handshake_retry.py, which only exercises the
retry path and never needs a cryptographically valid response.

Copertura:
  C01 — no identity_verifier, server signs nothing → handshake succeeds
  C02 — identity_verifier configured, server signs correctly → succeeds
  C03 — identity_verifier configured, server signs nothing → StlsHandshakeFailed
  C04 — identity_verifier configured, server's signature is tampered → StlsHandshakeFailed
  C05 — STLS_HANDSHAKE_IDENTITY_REQUIRED=true, no identity_verifier configured → StlsHandshakeFailed
"""

import base64

import httpx
import pytest

pytest.importorskip("oqs", reason="liboqs-python not installed in this environment (optional [pqc] extra)")

from stls_core.stls_core_client_handshake import StlsHandshakeFailed, perform_pqc_client_handshake
from stls_core.stls_core_handshake_pqc import PQCHandshakeRequest, PQCHandshakeResponse
from stls_core.stls_core_handshake_identity import (
    StaticPinnedKeySigner,
    StaticPinnedKeyVerifier,
    build_handshake_identity_transcript,
    ed25519_generate_keypair,
)
from stls_core.stls_core_crypto import compute_handshake_proof
from stls_core.providers.stls_core_providers_pqc import mlkem_encap, x25519_exchange, x25519_generate_keypair, derive_hybrid_key

_NO_DELAY = 0.0


def _mock_client(handler) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def _server_handler(signer=None):
    """Builds a sync httpx.MockTransport handler that runs a genuine PQC handshake server-side (not via perform_pqc_handshake(), which is async — this stays sync to fit MockTransport)."""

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


async def test_C01_no_verifier_no_signer_succeeds():
    async with _mock_client(_server_handler(signer=None)) as client:
        session_id, transport = await perform_pqc_client_handshake(
            "http://agent.test", client_id="test-client", httpx_client=client, identity_verifier=None,
        )
    assert session_id and transport is not None


async def test_C02_verifier_and_matching_signer_succeeds():
    priv, pub = ed25519_generate_keypair()
    signer = StaticPinnedKeySigner(ed25519_private_key=priv)
    verifier = StaticPinnedKeyVerifier(ed25519_public_key=pub)
    async with _mock_client(_server_handler(signer=signer)) as client:
        session_id, transport = await perform_pqc_client_handshake(
            "http://agent.test", client_id="test-client", httpx_client=client, identity_verifier=verifier,
        )
    assert session_id and transport is not None


async def test_C03_verifier_configured_server_signs_nothing_fails():
    _, pub = ed25519_generate_keypair()
    verifier = StaticPinnedKeyVerifier(ed25519_public_key=pub)
    async with _mock_client(_server_handler(signer=None)) as client:
        with pytest.raises(StlsHandshakeFailed, match="identity signature"):
            await perform_pqc_client_handshake(
                "http://agent.test", client_id="test-client", httpx_client=client, identity_verifier=verifier,
            )


async def test_C04_tampered_server_signature_fails():
    priv, _ = ed25519_generate_keypair()
    _, other_pub = ed25519_generate_keypair()  # a DIFFERENT keypair — simulates an attacker's forged signature not matching the client's pinned key
    signer = StaticPinnedKeySigner(ed25519_private_key=priv)
    verifier = StaticPinnedKeyVerifier(ed25519_public_key=other_pub)
    async with _mock_client(_server_handler(signer=signer)) as client:
        with pytest.raises(StlsHandshakeFailed, match="identity signature"):
            await perform_pqc_client_handshake(
                "http://agent.test", client_id="test-client", httpx_client=client, identity_verifier=verifier,
            )


async def test_C05_required_without_verifier_configured_fails(monkeypatch):
    monkeypatch.setenv("STLS_HANDSHAKE_IDENTITY_REQUIRED", "true")
    async with _mock_client(_server_handler(signer=None)) as client:
        with pytest.raises(StlsHandshakeFailed, match="STLS_HANDSHAKE_IDENTITY_REQUIRED"):
            await perform_pqc_client_handshake(
                "http://agent.test", client_id="test-client", httpx_client=client, identity_verifier=None,
            )

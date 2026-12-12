"""
bootstrap_keys.py — 21_server_protocol_hardening
--------------------------------------------------
One-time setup: generates the server's long-term handshake identity
keypair (issue #99) — hybrid Ed25519 + ML-DSA-65 — and writes it out
as two SEPARATE files, one per side, same pairing convention as the
other numbered server/client sample pairs (e.g. 10/13/16/20):

  - server_keys.json, right here      — the *private* signing keys
  - ../../client/21_client_protocol_hardening/client_keys.json
                                       — the corresponding *public*
                                         trusted keys only

This script is the ONLY thing that ever sees both halves at once — it
plays the role of the out-of-band key-exchange step that real-world
pinning requires (same spirit as SSH host-key pinning, per issue #99's
own remediation note: the pinned key is exchanged once, out of band,
never negotiated on the wire). server.py and client.py each only ever
read their own file.

Run once before server.py/client.py:
    python bootstrap_keys.py
"""

from __future__ import annotations

import base64
import json
from pathlib import Path

from stls_core.stls_core_handshake_identity import (
    ed25519_generate_keypair,
    mldsa_generate_keypair,
)

HERE = Path(__file__).parent
CLIENT_DIR = HERE.parent.parent / "client" / "21_client_protocol_hardening"


def main() -> None:
    ed25519_priv, ed25519_pub = ed25519_generate_keypair()
    mldsa_pub, mldsa_sk = mldsa_generate_keypair()

    server_keys = {
        "STLS_HANDSHAKE_IDENTITY_SIGNING_KEY_ED25519": base64.b64encode(ed25519_priv).decode(),
        "STLS_HANDSHAKE_IDENTITY_SIGNING_KEY_MLDSA": base64.b64encode(mldsa_sk).decode(),
    }
    client_keys = {
        "STLS_HANDSHAKE_IDENTITY_TRUSTED_KEY_ED25519": base64.b64encode(ed25519_pub).decode(),
        "STLS_HANDSHAKE_IDENTITY_TRUSTED_KEY_MLDSA": base64.b64encode(mldsa_pub).decode(),
    }

    server_out = HERE / "server_keys.json"
    server_out.write_text(json.dumps(server_keys, indent=2))
    print(f"Wrote {server_out} (private — server.py only)")

    if not CLIENT_DIR.exists():
        raise SystemExit(
            f"{CLIENT_DIR} not found — expected the paired client sample "
            "next to this one (samples/client/21_client_protocol_hardening)."
        )
    client_out = CLIENT_DIR / "client_keys.json"
    client_out.write_text(json.dumps(client_keys, indent=2))
    print(f"Wrote {client_out} (public — client.py only)")


if __name__ == "__main__":
    main()

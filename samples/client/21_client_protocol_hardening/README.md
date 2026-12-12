# 21_client_protocol_hardening — handshake identity, version negotiation & anti-replay

Client half of the pair with
[`samples/server/21_server_protocol_hardening`](../../server/21_server_protocol_hardening) —
see that README for the full picture (issues #99, #106, #100) and the
distinction from `samples/server/19_identity_presentation`'s unrelated
`identity_verifier=`.

`client.py` reads `client_keys.json` — written into this directory by
the server sample's `bootstrap_keys.py` — and runs three scenarios in
sequence against the running server:

1. **Correct trusted key configured** (issue #99) — handshake
   succeeds, the server's signature verifies against the pinned
   public key, a normal message round-trips.
2. **Exact replay of a captured envelope** (issue #100) — the
   identical encrypted bytes from a successful call are POSTed twice.
   The first delivery is accepted; the second is rejected with a
   `"Replay detected"` error, even though it's a perfectly
   well-formed, correctly-encrypted message — it's simply been seen
   before. A freshly-encrypted second message (different IV) would
   succeed normally; only the EXACT replay is rejected.
3. **Wrong trusted key configured** — simulates either a misconfigured
   pin or an active MITM presenting its own, differently-signed
   handshake: the client is given an unrelated, freshly-generated
   public key instead of the server's real one.
   `create_pqc_a2a_transport()` raises `RuntimeError` immediately — the
   handshake is rejected outright, not silently accepted with a
   mismatched identity.

## Running it

```bash
# terminal 1
cd samples/server/21_server_protocol_hardening
python bootstrap_keys.py        # writes client_keys.json here too
python server.py

# terminal 2 — this directory
cd samples/client/21_client_protocol_hardening
python client.py
```

`SERVER_URL` (env var, default `http://localhost:8021`) points at a
differently-hosted server if needed.

## Known limitation (by design, not a bug)

This client only ever reads its own `client_keys.json` (public key
material). It never sees the server's private signing key — that file
(`server_keys.json`) lives only in the paired server directory,
exactly as a real deployment would keep it.

# 21_server_protocol_hardening — handshake identity, version negotiation & anti-replay

Demonstrates issues #99, #106 and #100: three independently opt-in
hardenings on top of the PQC handshake and the encrypted traffic that
follows it. Paired with
[`samples/client/21_client_protocol_hardening`](../../client/21_client_protocol_hardening),
same numbering convention as the other server/client sample pairs
(10, 13, 16, 20). Two processes, no external infrastructure required
(`STLS_ANTI_REPLAY_BACKEND=redis` for the multi-replica variant is
optional, see below).

**Not to be confused with** `samples/server/19_identity_presentation`
(`identity_verifier=`, issue #15/#46): that's a check on WHO is calling
(the client's DID/Verifiable-Credential identity). This sample is about
WHICH SERVER the client's handshake actually reached (the server's own
long-term identity) — same word, two unrelated mechanisms protecting
different things. They compose fine together but neither needs the
other.

## What's actually new on the wire

- **`PQCHandshakeRequest.supported_protocols`** (issue #106): the
  client declares every protocol version it speaks; the server
  negotiates the highest one both sides support instead of a fixed
  "1.0". The paired client always offers `["1.0", "2.0"]`, so every
  handshake negotiates "2.0".
- **`PQCHandshakeResponse.identity_signatures`** (issue #99): present
  only when the server has a signing key configured — a hybrid
  Ed25519 + ML-DSA-65 signature over the handshake transcript,
  including the server's X25519 public key and ML-KEM ciphertext (not
  just `session_id`/`kid`/`protocol` like the existing HMAC proof) —
  see `stls_core_handshake_identity.py`'s own docstring for why that
  distinction actually matters against a two-sided MITM.
- Nothing new on the wire for anti-replay (issue #100) — it tracks the
  envelope's existing IV server-side, nothing the client sends changes.

## Flow

1. Here, `bootstrap_keys.py` generates the server's long-term handshake
   identity keypair (hybrid Ed25519 + ML-DSA-65) and writes it out as
   two SEPARATE files, same convention as the generated identity/config
   files in the other numbered sample pairs: `server_keys.json` right
   here (private signing keys, never leaves this directory) and
   `../../client/21_client_protocol_hardening/client_keys.json` (the
   corresponding public trusted keys only). This script is the only
   place that ever sees both halves — it plays the role of the
   out-of-band key-exchange step real-world pinning requires, same
   spirit as exchanging an SSH host key once, never over the wire.
2. `server.py` — an echo agent over `/secure-a2a` (PQC provider). Reads
   `server_keys.json` into `STLS_HANDSHAKE_IDENTITY_SIGNING_KEY_*`
   before registering the handshake route, and passes
   `anti_replay=AntiReplayWindowFactory.build()` to
   `create_secure_a2a_endpoint()`.
3. The paired client's `client.py` runs three scenarios in sequence
   against this running server (see its own README for what each one
   does).

## Running it

```bash
# terminal 1 — this directory
cd samples/server/21_server_protocol_hardening
python bootstrap_keys.py        # also writes client_keys.json into the paired client dir
python server.py

# terminal 2
cd samples/client/21_client_protocol_hardening
python client.py
```

### Things to try

- **Default behavior is unchanged.** Restart with
  `IDENTITY_ENABLED=false python server.py` — handshakes still succeed
  (negotiating "2.0" still, since that's purely #106's concern), but
  `identity_signatures` comes back empty and the client's scenario 3
  no longer makes sense to run (there's nothing to verify against).
  Anti-replay (issue #100) is left unconditionally on in this sample
  to show the two opt-ins are independent of each other — comment out
  `anti_replay=` below to see the client's scenario 2 stop rejecting
  the replay.
- **Multi-replica anti-replay.** Set `STLS_ANTI_REPLAY_BACKEND=redis`
  (and have a Redis reachable at `STLS_ANTI_REPLAY_REDIS_URL`, default
  `redis://localhost:6379`) before starting `server.py` — the replay in
  scenario 2 is still rejected, now backed by Redis instead of an
  in-process dict, so it would also catch a replay landing on a
  DIFFERENT server replica than the one that saw the original message.
- **`STLS_HANDSHAKE_IDENTITY_REQUIRED=true`** makes a handshake with NO
  trusted-key configured on the client side get rejected too
  (fail-closed) instead of just missing a signature it never checked —
  try it with `IDENTITY_ENABLED=true python server.py` and a
  `client.py` run that never sets the trusted-key env vars at all.

## Known limitation (by design, not a bug)

`bootstrap_keys.py` is the one script that generates both halves of
the keypair and writes each to its own directory. A real deployment
generates the keypair once, keeps the private half on the server
only, and distributes the public half to clients through whatever
out-of-band channel it already trusts for pinning — exactly like an
SSH host key, never over the handshake itself.

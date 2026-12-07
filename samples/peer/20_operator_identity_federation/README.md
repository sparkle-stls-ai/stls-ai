# 20_operator_identity_federation — Meridian ↔ Helios

A demo for anyone who needs to understand *what* `stls-identity`'s two
credential types are for and *why* cross-language interoperability
matters here — not just for developers. No crypto background assumed;
run it and read along.

## The story

**Meridian** and **Helios** are two network operators in a federation
agreement. Meridian is built in Python. Helios is built in Node.js —
two completely independent codebases, two different companies, no
shared database, no shared library beyond the open credential format
both sides speak.

During an incident, Helios needs Meridian to reroute traffic on a
network segment Helios doesn't own (`MER-SEG-7`). Meridian already
agreed to this, ahead of time: it handed Helios a digital **permission
slip** for exactly this situation. When the moment comes, Helios shows
up with two things:

1. **A permission slip** (an *Operational Credential*) — "Meridian
   authorized me, specifically, to call `reroute_traffic` on
   `MER-SEG-7`, until this time today."
2. **A copy of Meridian's own ID card** (a *Network Authority
   Credential*) — because a permission slip is only as trustworthy as
   whoever signed it. Meridian hands over a copy of its own ID
   alongside every slip it issues, precisely so this can be checked
   every time, not just once.

Meridian checks both, together, every time Helios calls: is the slip
genuine and still valid, *and* is Meridian's own standing (the thing
that makes the slip worth anything) still good right now? Being a
recognized partner and being authorized to do one specific thing are
two different guarantees — this demo makes that difference impossible
to miss.

## What you'll actually see run

Six real, independent processes, two languages, zero code shared
between the Python and Node halves beyond the wire format itself:

```mermaid
flowchart LR
    subgraph GA["Governing Authority (bootstrap only)"]
        BOOT["bootstrap_identities.py\nissues Helios's ID card\nissues Meridian's ID card (role: grantor)"]
    end

    subgraph Meridian["Meridian — Python"]
        MA["meridian_agent\nA2A server, PQC-encrypted\nchecks both credentials"]
        MMCP["meridian_mcp_server\n(Python, stls_mcp)\ntool: check_and_apply_reroute"]
        MA -->|"MCP call"| MMCP
    end

    subgraph Helios["Helios — Node.js"]
        HA["helios_agent\nhand-rolled A2A+PQC client\npresents both credentials"]
        HMCP["helios_mcp_server\n(Node, stls_mcp)\ntool: log_incident"]
        HA -->|"MCP call"| HMCP
    end

    BOOT -.->|"issues once"| HA
    BOOT -.->|"issues once"| MA
    HA <==>|"A2A over PQC-encrypted channel\n+ identity presentation"| MA

    REDIS[("Redis\n(required — see below)")]
    MA -.->|"status lists: revocation checks, for real"| REDIS
```

1. `bootstrap_identities.py` (Python) plays the Governing Authority for
   a moment: issues Helios's ID card, issues Meridian's ID card (with
   the `grantor` role, required before Meridian may delegate anything
   at all), then has Meridian issue Helios the permission slip. Two
   copies of the slip are actually issued — one valid for ~10 minutes,
   one already expired — for the "bad delegation" step below.
2. `meridian_agent` (Python) is the only thing Helios ever talks to
   directly: an A2A agent with exactly one real skill
   (`reroute_traffic`), behind a PQC-encrypted channel, gated by
   `stls_identity`'s `RequestPresentationVerifier`.
3. `meridian_mcp_server` (Python) is Meridian's own internal tool —
   Meridian calls it over MCP, *after* the identity check already
   passed, to actually (simulate) applying the reroute.
4. `helios_agent` (Node.js) is Helios's side of the call — see "Why
   there's no `node/stls-a2a`" below.
5. `helios_mcp_server` (Node.js) is Helios's own internal tool: after
   each call to Meridian, Helios logs the outcome into its own (fake)
   incident system over MCP.
6. Redis — see "Why Redis is required" below; this is the one piece of
   real infrastructure this demo needs.

## Why there's no `node/stls-a2a`

There isn't one in this repo — only `python/stls-a2a` exists. `node/`
has `stls-core` (encryption), `stls-identity` (credentials) and
`stls-mcp`, but no A2A protocol library. So `helios_agent/client.ts` is
a **small, hand-rolled A2A+PQC client**, not a general-purpose SDK —
same spirit as the existing
[`samples/peer/18_naas_federation/app/buyer.ts`](../18_naas_federation/app/buyer.ts),
which already talks to a Python `stls_a2a` server from Node this way.
It uses `stls-core`'s real `performPqcClientHandshake()` for the
encrypted channel and builds the plain JSON-RPC A2A envelope
(`{jsonrpc, method, params, id}`) by hand — that part is just JSON,
not something that needs a library. Don't mistake this file for a
reusable Node A2A client; it does exactly what this one demo needs.

## Why Redis is required (unlike `19_identity_presentation`)

This sample needs a real, reachable Redis (`REDIS_URL`, default
`redis://localhost:6379/2`) — it is **not** optional, and this demo
does **not** work with zero infrastructure. `stls_identity.StatusListManager`
has no in-memory variant: it hard-requires a `redis.asyncio.Redis`
client (the in-memory status-list stand-in some other samples use is a
*local stub those samples define themselves*, not part of the
library). The whole point of this demo's third step is a *real*
revocation taking effect against *real* state — faking that with a
stub would undercut the one thing it's trying to show. A plain local
`redis-server`, or `docker run -p 6379:6379 redis`, is enough.

### Why `/2`, specifically — a real incident, not a style choice

**This sample's Redis config must stay on its own dedicated db,
distinct from any real deployment on the same host.** Before this,
every `REDIS_URL` here was plain `redis://localhost:6379` (db 0,
`stls-core`'s/`stls-identity`'s own hardcoded default whenever a more
specific `*_REDIS_URL` isn't set) — the exact same default
`samples/server/sofia-admin` uses. On a machine running both samples
against the same local Redis, that is not a style difference, it's
the same keyspace: same `IDENTITY_KEYSTORE_REDIS_NAMESPACE`
(`stls:identity:signingkey`, also a shared default), AND this sample's
Governing Authority happens to use the same generic agent_id,
`"governing-authority"`, sofia-admin's own real Governing Authority
uses for the exact same reason (`request_presentation_verifier_from_env()`
resolves it from this same keystore). Running `bootstrap_identities.py`
here, twice, silently overwrote — and then permanently broke —
sofia-admin's real Governing Authority signing key: first with this
sample's own freshly-generated key (no crash, just a silent swap:
`get_or_create()` found "an existing key" and kept it, having no way
to know it belonged to a different deployment), then, after turning on
`STLS_CORE_ATREST_KEY` here, with a *second* fresh key sealed under
this sample's own KEK — which sofia-admin's `server/redis/server.py`
(no KEK of its own) could no longer even parse (`ValueError: An
Ed25519 private key is 32 bytes long`), crashing on startup until
sofia-admin's identity data was reset and re-bootstrapped from
scratch.

`/2` is not shared with anything else in this repo:
`samples/server/sofia-admin` defaults to `/0`, `operator-b` (inside
that same sample) explicitly uses `/1` — this sample now follows that
exact convention rather than ignoring it. Every `REDIS_URL` and every
`*_REDIS_URL` override in this sample's own `.env`/`.env.example`
files (root and `meridian_agent/`) must keep the same `/2` suffix.
Never remove it, and never point any of this sample's Redis config at
a host that might also be running a real deployment without first
giving it an equally dedicated, non-default db of its own.

## Encryption at rest for the signing keys (issue #49)

Optional, off by default. `IDENTITY_KEYSTORE_BACKEND=redis` above (in
`.env`) makes `bootstrap_identities.py` write Helios's, Meridian's and
the Governing Authority's own signing keys into Redis for real
(`stls:identity:signingkey:*`, inspectable via `redis-cli`) — on top
of, not instead of, the file-based handoff
(`helios_identity.json`/`meridian_identity.json`) the demo actually
runs on. Without a KEK those keys sit in Redis in plaintext;
`RedisIdentityKeystore` logs a one-time warning about this at
construction (`STLS_CORE_ATREST_KEY is not set`) if you ever turn
`IDENTITY_KEYSTORE_BACKEND=redis` on.

To stop that: set `STLS_CORE_ATREST_KEY` in this sample's own `.env`
to a base64, 32-byte key (`openssl rand -base64 32`) and re-run
`bootstrap_identities.py`. `RedisIdentityKeystore` (`stls_identity`)
then seals every key with AES-256-GCM before writing it, under a KEK
derived from that value — `stls_core.AtRestCipher`, the same mechanism
`stls-core`'s own Redis-backed session/key cache uses (issue #20),
with its own domain-separation label so one KEK can serve both without
key reuse across them.

Safe to turn on *here* at any point, because this whole sample is
ephemeral and local: `bootstrap_identities.py` always issues
brand-new keys and credentials on every run, so there is never a
pre-existing plaintext entry to migrate. That is NOT true in general —
`get()` on a key that was written in plaintext, read back after a KEK
is introduced, fails to decrypt, logs an error and returns `None`;
`get_or_create()` then reads that as "never bootstrapped" and silently
mints a **brand-new** key, orphaning whatever DID Document already
advertised the old one. In a real deployment where keys need to
survive the change (e.g. `samples/server/sofia-admin`), that is why
turning this on is a full reset-and-re-bootstrap of that operator's
identity data (see `identity_manager/reset_identity_data.py` there),
never an in-place flip of this one setting.

## Running it

```bash
cd samples/peer/20_operator_identity_federation
redis-server &                  # if you don't already have one running

python bootstrap_identities.py  # once
python run_demo.py              # the one thing you actually run
```

Every `.env.example` here is only for overriding a default (port,
`REDIS_URL`, etc.) — nothing needs to be copied to `.env` to run the
demo as-is; `run_demo.py` creates the two Node processes' `.env` files
for you the first time (Node's `--env-file` flag, unlike
python-dotenv, errors out if the file is simply missing). `npm
install` is still needed once in `helios_agent/` and
`helios_mcp_server/` before the first run.

`run_demo.py` starts the three background services for you, waits for
them to be reachable, then walks through the four steps below,
pausing for Enter before each one and explaining what's about to
happen. Everything runs on `localhost` — nothing here talks to the
real internet.

## The four things to try

1. **The happy path.** Helios presents a valid permission slip
   together with Meridian's own, currently-good ID card. Accepted:
   Meridian's own MCP tool runs, the reroute is "applied", and Helios
   logs it as an incident ticket.
2. **The right slip, the wrong ask (issue #74).** Same valid,
   unexpired permission slip as step 1 — the delegation itself checks
   out perfectly, Meridian's own ID card is fine. But this time Helios
   asks Meridian to reroute a *different* segment (`MER-SEG-9`) than
   the one the slip actually authorizes (`MER-SEG-7`). Rejected before
   Meridian's own MCP tool is ever called: proving a valid grant
   exists is a different question from proving THIS call matches it —
   `_reroute_traffic_handler` checks the second one explicitly now,
   via `stls_a2a.verified_identity()`. Before this fix, nothing did.
3. **A stale permission slip.** Same request as step 1, but the slip
   presented has already expired. Meridian's own ID card is completely
   unaffected and still valid — only the specific grant is stale.
   Rejected before Meridian's tool is ever called: being a recognized
   partner didn't help, because that was never the thing being
   checked at this step.
4. **The point of the whole demo.** `run_demo.py` revokes **Meridian's
   own ID card** — not the permission slip, which is untouched and
   still inside its 10-minute window. Helios then presents the *exact
   same slip* that worked in step 1. Rejected anyway: a permission is
   only as good as the current standing of whoever granted it, checked
   fresh on every call, not frozen at the moment it was issued.

## What's actually on the wire (for the curious)

- The encrypted channel: standard STLS PQC handshake
  (`POST /stls/pqc/handshake`, X25519 + ML-KEM-768), then every
  `POST /agents/meridian/secure-a2a` body is an AES-256-GCM envelope
  (`{version, session_id, iv, ciphertext, tag, mac}`) — identical wire
  shape on both the Python and Node sides, that's what makes this a
  real cross-language channel, not just a cross-language credential.
- The identity layer travels **outside** that encryption, as a plain
  HTTP header, `X-STLS-Identity-Presentation`: base64 of a signed
  `VerifiablePresentation` JSON. First call gets back HTTP 401 with
  `error.code: -32005` (`ERR_IDENTITY_CHALLENGE_REQUIRED`) and a fresh
  challenge in plaintext; the retry attaches the header and succeeds
  or fails on its own.
- `Sentinel.unpackPresentation()`/`unpack_presentation()` only accepts
  two shapes, ever: one bare `NetworkAuthorityCredential`, or exactly
  a pair — one `OperationalCredential` plus **the Grantor's own**
  `NetworkAuthorityCredential`. There is no "holder's own identity +
  operational credential" shape; this demo's whole design follows from
  that constraint rather than working around it.
- Scope (`{"action": "reroute_traffic", "segment": "MER-SEG-7"}`) is
  opaque to `Sentinel` by design — it never checks whether the scope
  matches what was actually requested. That check is `meridian_agent`'s
  own job, and (issue #74) it now actually does it: `_reroute_traffic_handler`
  reads the verified scope back via `stls_a2a.verified_identity(request)`
  and rejects the call if `segment` doesn't match what Helios's
  credential was actually delegated for — identity proves a grant
  exists, this is the separate check that it covers THIS call.

## Known limitation (by design, not a bug)

`meridian_agent`'s `status_resolver` reads straight from Redis via
`StatusListManager.is_revoked()` instead of fetching a *published*
`StatusListCredential` document over HTTP
(`stls_identity.fetch_remote_credential_status`, the production path).
Standing up a status-list-publishing HTTP endpoint is real
infrastructure this demo doesn't otherwise need — reading the
authoritative bit directly is still a genuine check against real Redis
state, just skipping that one layer. A real deployment should use the
HTTP-published path so a Verifier never needs direct Redis access to
an Issuer's revocation data.

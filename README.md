# STLS-AI

**Symmetric Transport Layer Security for AI agents.** Quantum-safe,
application-layer encryption for Agent-to-Agent (A2A) and Model Context
Protocol (MCP) traffic, plus a DID/Verifiable-Credential identity layer
to go with it — in Python and Node.js, byte-for-byte interoperable.

[![License: AGPL v3](https://img.shields.io/badge/license-AGPLv3-blue.svg)](LICENSE)
[![Commercial license available](https://img.shields.io/badge/license-commercial%20available-informational.svg)](LICENSE-COMMERCIAL.md)
[![Python](https://img.shields.io/badge/python-3.12%2B-3776AB.svg)](python)
[![Node](https://img.shields.io/badge/node-%E2%89%A520-339933.svg)](node)

---

## Why STLS exists

TLS protects a connection. It does not protect a message once that
connection terminates — at a load balancer, an ingress proxy, a service
mesh sidecar, or anywhere else traffic is decrypted and re-encrypted on
its way to an AI agent, an MCP tool server, or a hosted model. Agent
traffic increasingly crosses exactly those boundaries: A2A calls between
agents run by different organizations, MCP calls from an agent to a tool
server it does not operate, requests relayed through brokers and
gateways.

STLS adds a second, **application-layer** encrypted channel on top of
whatever transport is already there. The session key never crosses the
wire — client and server each derive it independently from a shared key
provider and prove possession of it via an HMAC challenge-response — and
that key material can itself come from a quantum-safe source: a
software hybrid (X25519 + ML-KEM-768, NIST FIPS 203) with no external
dependency, or real QKD-derived keys via Arqit's SKA-Platform™. The
protocol surface (A2A, MCP) is untouched: a plain client still sees a
spec-compliant A2A or MCP endpoint; the encrypted endpoint sits
alongside it, not instead of it.

## Architecture

```mermaid
flowchart TB
    subgraph Agents[" "]
        direction LR
        A2APeer["Remote A2A agent"]
        MCPHost["MCP host / AI app<br/>(Claude Desktop, claude.ai, …)"]
    end

    subgraph Protocols["Protocol extensions"]
        direction LR
        A2A["stls-a2a<br/>A2A JSON-RPC over /secure-a2a"]
        MCP["stls-mcp<br/>MCP JSON-RPC over /mcp-stls"]
    end

    subgraph Foundation["Shared foundation"]
        direction LR
        CORE["stls-core<br/>AES-256-GCM · HMAC-SHA256 · HKDF-Expand<br/>proof-of-possession handshake · session cache · API-key auth"]
        IDENT["stls-identity<br/>DID (did:web) · Verifiable Credentials<br/>delegation chains · revocation · Sentinel verifier"]
    end

    subgraph Providers["Pluggable key providers"]
        direction LR
        BASE["base<br/>fixed key — dev/test"]
        PQC["pqc<br/>hybrid X25519 + ML-KEM-768<br/>software, no external service"]
        ARQIT["arqit_py<br/>Arqit SKA-Platform™<br/>QKD-grade key agreement"]
    end

    A2APeer <-->|encrypted A2A| A2A
    MCPHost <-->|encrypted MCP, plain /mcp untouched| MCP
    A2A --> CORE
    MCP --> CORE
    IDENT -. "verifies caller identity and delegation" .-> A2A
    CORE --> BASE
    CORE --> PQC
    CORE --> ARQIT
```

Every box above exists twice: once in Python (the reference
implementation) and, for `stls-core`, `stls-identity`, and `stls-mcp`,
again in Node.js — verified against each other with real
cross-language tests, not just "should be compatible"
(`node/stls-core`, `node/stls-identity`, `node/stls-mcp`).
`stls-a2a` is Python-only today.

A Java/JVM port of `stls-core` (`java/stls-core`) is done —
`stls-identity`/`stls-a2a`/`stls-mcp` have no Java port yet, but
every one of `stls-core`'s own packages is ported, including a native Arqit provider (talks
to the real Arqit Java SDK in-process, no sidecar). That provider has
since been verified against the real Arqit cloud end-to-end, including
P2P session-key agreement (a committed, skip-by-default test —
`ArqitRealCloudEndToEndTest`); the investigation surfaced and fixed a
real bug shared identically with `arqit_py` (P2P keys were silently
dropped before reaching the Arqit SDK's own receiver-side key lookup);
see its own README for porting status. Issue #94's actual motivating
use case — a real Spring Boot webservice using this transport — now
has a working sample pair (`samples/server/20_server_springboot` /
`samples/client/20_client_springboot`), verified PASS end to end
against all three providers, `arqit` against the real cloud (issue
#110: the Arqit SDK's FIPS BouncyCastle runtime requirement and
Spring's own classpath are kept apart via an isolated classloader,
`ArqitIsolatedClassLoader`, built only if `KEY_PROVIDER_NAME=arqit` is
actually used — a `base`/`pqc`-only deployment carries none of that
complexity). Issue #105 (Redis-backed identity-challenge cache) isn't
ported here, and there's no `21_`-style sample exercising the
protocol-hardening trio in Java either (only the pre-hardening
`20_*_springboot` pair above) — both deliberately deferred until
`stls-identity`/`stls-a2a`/`stls-mcp` get a Java port too: #105's cache
exists in `python`/`node` `stls-core` purely to back `stls-mcp`/
`stls-a2a`'s identity-presentation flow, and a hardening-trio sample
makes more sense alongside those packages than on its own. This
package isn't published anywhere (Maven Central, GitHub Packages) —
issue #95, descoped rather than blocked: verifying the `ai.stls`
namespace needs DNS access to `stls.ai` that nobody on this project
currently has — `./gradlew build`/`publishToMavenLocal` (see its own
README) are the supported way to get a jar out of it instead.

## Repository layout

```
stls-ai/
├── python/
│   ├── stls-core/        # crypto, handshake, session cache, key providers, API-key auth
│   ├── stls-identity/     # DID + Verifiable Credential identity layer
│   ├── stls-a2a/          # A2A protocol extension (optional adapters: Google ADK, LangChain, LangGraph, Semantic Kernel, custom)
│   └── stls-mcp/          # MCP protocol extension (official MCP SDK, zero modifications)
├── node/
│   ├── stls-core/         # TypeScript port of python/stls-core
│   ├── stls-identity/     # TypeScript port of python/stls-identity
│   └── stls-mcp/          # TypeScript port of python/stls-mcp
├── java/
│   └── stls-core/         # Java/JVM port of python/stls-core (done — see its README)
└── samples/
    ├── client/             # example A2A/MCP clients (plain SDK, secure React chat client)
    ├── server/             # example agent servers across frameworks and providers
    ├── peer/               # peer-to-peer (no client/server split) stls-core usage
    ├── game/               # multi-agent, multi-framework use cases over secure A2A
    └── adk_tests/          # standalone Google ADK experiments
```

## Packages

| Package | Language | Version | What it provides |
|---|---|---|---|
| [`stls-core`](python/stls-core) | Python ≥3.12 | 0.1.16 | Protocol-agnostic crypto, session cache, handshake (incl. optional long-term identity signature + version negotiation, issues #99/#106), anti-replay window (issue #100), key providers, API-key auth. The common foundation. |
| [`stls-identity`](python/stls-identity) | Python ≥3.12 | 0.1.13 | DID documents, Identity/Operational Verifiable Credentials, delegation, revocation, Trust Anchor Registry, Sentinel verifier, per-agent key rotation. |
| [`stls-a2a`](python/stls-a2a) | Python ≥3.12 | 0.1.24 | Secure A2A transport, task lifecycle (default atomic idempotency, issue #104), agent cards, agent registry, optional DID/VC identity-presentation hook, optional anti-replay window. Framework adapters (Google ADK, LangChain, LangGraph, Semantic Kernel) are optional extras, not installed by default. |
| [`stls-mcp`](python/stls-mcp) | Python ≥3.12 | 0.1.15 | Encrypted MCP endpoint (`/mcp-stls`) alongside a 100%-standard MCP endpoint (`/mcp`), built on the official MCP SDK; optional DID/VC identity-presentation hook, optional anti-replay window. |
| [`stls-core`](node/stls-core) | Node.js ≥20 / TS | 0.1.16 | TypeScript port of `python/stls-core` — bit-compatible wire format, cross-language tested, including the optional long-term identity signature + version negotiation (issues #99/#106) and anti-replay window (issue #100). |
| [`stls-identity`](node/stls-identity) | Node.js ≥20 / TS | 0.1.13 | TypeScript port of `python/stls-identity` — same DID/VC wire format, cross-language tested. |
| [`stls-mcp`](node/stls-mcp) | Node.js ≥20 / TS | 0.1.15 | TypeScript port of `python/stls-mcp` — same dual-endpoint design, verified against the Python server/client; optional anti-replay window (issue #100), long-term handshake identity (#99) applies automatically via `stls-core`. |
| [`stls-core`](java/stls-core) | Java ≥17 | 0.1.16 | **Done** (`stls-identity`/`stls-a2a`/`stls-mcp` have no Java port yet — see below) — Java/JVM port of `python/stls-core`. Crypto core, the `base` and `pqc` providers (BouncyCastle, ML-KEM-768 + X25519), in-memory and Redis-backed session caches, both handshake flows, the client-side HTTP handshake driver (`java.net.http.HttpClient`, no new dependency), the provider factories, at-rest encryption, API-key auth (incl. Postgres/Redis loaders and a background refresher), the full Arqit provider (key-store layer plus a native SDK-calling provider that talks to the real Arqit Java SDK in-process, no sidecar — `KeyProviderFactory` resolves it reflectively so the module still builds without the proprietary jars), and the protocol-hardening trio (long-term handshake identity + version negotiation, issues #99/#106; anti-replay window, issue #100) are ported and tested (a full client/server handshake + encrypted round trip works end to end over real HTTP, against `base`/`pqc`, with sessions surviving via a real Redis); the Arqit provider has since been verified against the real Arqit cloud too, including P2P session-key agreement, via a committed skip-by-default test (`ArqitRealCloudEndToEndTest`); found and fixed a real bug shared identically with `arqit_py` along the way, see its README for status. The #99/#106/#100 trio is cross-language verified in all 6 signature directions plus two real end-to-end handshakes against live Python and Node clients. Issue #105 (Redis-backed identity-challenge cache) deliberately not ported here — it exists in `python`/`node` `stls-core` purely to back `stls-mcp`/`stls-a2a`'s identity-presentation flow, neither of which has a Java port yet to need it for; revisit once one does. Its actual motivating use case, a real Spring Boot webservice, now has a working sample pair (`samples/{server,client}/20_*_springboot`), verified PASS against all three providers, `arqit` via an isolated classloader (issue #110) that keeps its FIPS BouncyCastle requirement off the app's own classpath. Not published to Maven Central/GitHub Packages (issue #95, descoped — see its own README). |

Each package README documents its own installation, configuration, and
internals in depth — this document stays at the level of the whole
system.

## Key features

- **Proof-of-possession handshake** — the session key is never
  transmitted; client and server each derive it from a shared key
  provider and prove possession via an HMAC challenge on a random
  nonce, keyed by a dedicated derived proof key and binding the
  session ID, key ID, protocol and declared algorithms too — not just
  the nonce (`/stls/handshake`, `/stls/pqc/handshake`).
- **Optional long-term handshake identity + protocol version
  negotiation** (issues #99, #106): a hybrid Ed25519 + ML-DSA-65
  signature over the PQC handshake transcript, closing a gap the proof
  above can't — it only shows mutual possession of a key, not WHICH
  server, so a two-sided MITM running its own honest KEM exchange with
  each real peer independently is otherwise undetectable. Disabled by
  default; opt-in per side via pinned keys.
- **Optional anti-replay window** (issue #100): rejects a post-handshake
  message whose IV has already been seen for the same session, within
  a configurable window — no wire-format change, tracks the IV every
  encryption already generates rather than a new sequence number.
  Disabled by default.
- **Quantum-safe key providers**, interchangeable behind one interface:
  `base` (fixed key, dev/test), `pqc` (hybrid X25519 + ML-KEM-768,
  software-only, redistributable), `arqit_py` (Arqit SKA-Platform™,
  real QKD-grade key exchange).
- **Authenticated encryption**: AES-256-GCM, a full HMAC-SHA256 over the
  envelope, and HKDF-Expand domain separation between AES and HMAC key
  material.
- **"Absolutely standard on plain"**: in `stls-mcp`, the plaintext
  `/mcp` endpoint is generated by the official SDK, unmodified — a
  spec-compliant client never knows `/mcp-stls` exists.
- **Per-endpoint exposure control**: `create_secure_a2a_endpoint()` and
  `create_secure_mcp_app()` can each disable the plain or the encrypted
  endpoint independently (`enable_plain_endpoint`/`enable_secure_endpoint`),
  for deployments that only ever want one of the two reachable.
- **DID + Verifiable Credential identity** (`stls-identity`): agents get
  a persistent, third-party-verifiable identity — separate from
  authorization — with delegation chains, revocation, a Trust Anchor
  Registry, and per-agent key rotation (an agent's own DID Document
  keeps every past key generation, so a credential/presentation signed
  before a rotation still verifies), built on real RFC 8785 (JCS)
  canonicalization and Ed25519 signatures.
- **Delegated scope reaches the tool/action executor, not just the
  identity gate**: `stls-a2a`'s agent handler and `stls-mcp`'s tool
  callback can both read the caller's verified, delegated scope
  (`verified_identity()`/`get_verified_identity()`+`require_scope()`)
  and enforce it against the call's own parameters, deterministically,
  before any real effect — holds even for an LLM-driven agent (ADK/
  LangChain), since the model never participates in that check.
- **Pluggable auth**: from a static, timing-safe `AuthConfig` for small
  deployments to a full `ApiKeyManager` with static/file/Postgres
  loaders, Redis-backed caching, and revocation.
- **Framework adapters** for Google ADK, LangChain, Semantic Kernel, and
  custom agents, with automatically generated agent cards.
- **Verified cross-language interoperability**: Python ⇄ Node.js share
  the exact wire format, checked with real round-trip tests, not just
  reviewed for parity.

## Getting started

Each package is installed and configured independently — see its own
README for the full story:

```bash
# Python, e.g. stls-core
cd python/stls-core && uv venv && source .venv/bin/activate && uv pip install -e ".[dev]"

# Node.js, e.g. stls-core
cd node/stls-core && npm install && npm run build
```

`stls-a2a` and `stls-mcp` (both languages) depend on their sibling
`stls-core` as a local monorepo path today; see each package's README
for the exact dependency wiring and environment variables.

## Samples

[`samples/`](samples) holds example clients and servers exercising the
packages above against real agent frameworks and deployment targets:

- [`samples/client/a2a_sdk`](samples/client/a2a_sdk) — plain A2A SDK client, A2A 0.3.
- [`samples/client/a2a_sdk_1_0`](samples/client/a2a_sdk_1_0) — official `a2a-sdk` 1.x client, A2A 1.0 wire format, against `samples/server/4_custom_financial_agent`.
- [`samples/client/sofia-client`](samples/client/sofia-client) / [`samples/client/sofia-client-secure`](samples/client/sofia-client-secure) — twin React + TypeScript chat clients, kept functionally aligned: the first talks to plain A2A agents (`/a2a`), the second to secure ones (`/securea2a`) via a Python sidecar (`secure_transport.py`). Different default dev ports (3001/5174 vs 3000/5173) so both can run side by side.
- [`samples/client/10_client_ms`](samples/client/10_client_ms) / [`samples/server/10_server_ms`](samples/server/10_server_ms) — multi-server/multi-session `arqit_py` client+server test pair for `stls_a2a.SecureSessionManager`.
- [`samples/client/11_client_mcp_ms`](samples/client/11_client_mcp_ms) / [`samples/server/11_server_mcp_ms`](samples/server/11_server_mcp_ms) — the MCP analogue of the pair above, for `stls_mcp.SecureToolsetManager`.
- [`samples/client/12_client_mcp_ms`](samples/client/12_client_mcp_ms) / [`samples/server/12_server_mcp_ms`](samples/server/12_server_mcp_ms) — Node/TypeScript port of the `11_*_mcp_ms` pair.
- [`samples/client/13_client_core`](samples/client/13_client_core) / [`samples/server/13_server_core`](samples/server/13_server_core) — minimal 2-node bidirectional sample using only `node/stls-core` (no `stls-a2a`/`stls-mcp`), direction-labeled transport.
- [`samples/peer/14_peer_a_core`](samples/peer/14_peer_a_core) / [`14_peer_b_core`](samples/peer/14_peer_b_core) — two independent channels, symmetric peers (a different bidirectionality shape than `13_*_core`).
- [`samples/game/15_impostor`](samples/game/15_impostor) — three agent frameworks (Google ADK, Semantic Kernel, LangChain/LangGraph) playing a social deduction game entirely over secure A2A, including genuine peer-to-peer dialogue between players.
- [`samples/server/16_server_device_agent`](samples/server/16_server_device_agent) / [`samples/client/16_client_device_agent`](samples/client/16_client_device_agent) — one real Arqit device shared safely across N replicas via `arqit_device_agent.py` + `ARQIT_PY_DEVICE_ROLE=consumer` (issue #38's device-agent/consumer split).
- [`samples/peer/17_peer_a_core`](samples/peer/17_peer_a_core) / [`17_peer_b_core`](samples/peer/17_peer_b_core) — the device-agent/consumer split applied to a genuinely bidirectional peer (each side plays both roles), not just N replicas of one role.
- [`samples/peer/18_naas_federation`](samples/peer/18_naas_federation) — multi-party NaaS RFQ federation: one buyer company compares real quotes from two seller companies, each seller's receiving side running as 2 replicas behind the device-agent/consumer split, validated end to end on a real K8s cluster with both `pqc` and real `arqit_py` devices.
- [`samples/server/19_identity_presentation`](samples/server/19_identity_presentation) — `stls-identity`'s DID/Verifiable-Credential layer attached to a real secure A2A call for the first time (issue #15 gap #1): a Requestor presents a signed `VerifiablePresentation`, the Verifier agent challenges and checks it via `RequestPresentationVerifier`, all transparent to the caller via one automatic retry.
- [`samples/peer/20_operator_identity_federation`](samples/peer/20_operator_identity_federation) — two independent operator companies, Python ⇄ Node.js, delegation/revocation checked against real Redis. Four steps: a valid delegated grant accepted; the SAME valid grant rejected when the call's own parameters don't match what was actually delegated (issue #74 — identity and authorization for THIS call are different questions); an expired grant rejected; the Grantor's own identity revoked at the federation level, invalidating an otherwise-still-valid grant.
- [`samples/server/21_server_protocol_hardening`](samples/server/21_server_protocol_hardening) / [`samples/client/21_client_protocol_hardening`](samples/client/21_client_protocol_hardening) — the handshake's own protocol hardening (issues #99, #106, #100), distinct from the DID/VC caller-identity check above: a hybrid Ed25519+ML-DSA-65 signature over the handshake transcript authenticates the server itself (fails closed on a wrong/missing pinned key, simulating a MITM); version negotiation picks the highest protocol both sides support; an anti-replay window rejects an exact-byte replay of a previously-processed encrypted envelope while leaving every freshly-encrypted message untouched. A2A (Python only) and MCP are both covered; the MCP half doubles as a cross-language proof — a Python MCP server driven by the Node client and a Node MCP server driven by the Python client, same behavior either way. `java/stls-core` carries the same trio at the library level (see its README/CHANGELOG) and was verified with two real end-to-end handshakes against live Python and Node clients, but has no `21_`-style sample of its own yet (no Java sample app exists at all so far — only the Spring Boot smoke sample pair, `samples/{server,client}/20_*_springboot`, which predates this hardening and hasn't been updated to exercise it).
- [`samples/server/2_sk_financial_agent`](samples/server/2_sk_financial_agent) — Semantic Kernel financial agent.
- [`samples/server/5_adk_doc_gen`](samples/server/5_adk_doc_gen) — Google ADK document-generation agent.
- [`samples/server/sofia-admin`](samples/server/sofia-admin) — admin/management server with cloud deployment scaffolding.
- `samples/server/1_lc_financial_agent`, `3_adk_financial_agent`, `4_custom_financial_agent`, `server1`, `server3`, `server4`, `server6`–`server9` — smaller example servers exercising different framework and key-provider combinations.
- [`samples/adk_tests`](samples/adk_tests) — standalone Google ADK experiments outside the client/server pattern above.

Samples are for demonstration and are **not** covered by the dual
licensing described below — see [Licensing](#licensing).

## Licensing

STLS-AI is **dual-licensed**:

- **[GNU Affero General Public License v3.0 (AGPLv3)](LICENSE)** — free
  and open source. Use, study, modify, and redistribute it under the
  AGPLv3's terms, including its network-use copyleft (§13): if you run a
  modified version to provide a service over a network, you must offer
  its complete source to your users.
- **[Commercial license](LICENSE-COMMERCIAL.md)** — for embedding STLS
  in closed-source or proprietary products, or distributing it as part
  of a commercial SaaS offering, without the AGPLv3's source-disclosure
  obligations. Contact **ettore.pulieri@tisparkle.com**.

This applies to the six packages under `python/` and `node/` listed
above, each carrying its own `LICENSE` and `LICENSE-COMMERCIAL.md`.
`samples/` is excluded from this grant (see above). Vendored Arqit
SKA-Platform™ wheels (`*/arqit_wheels/`) remain under Arqit's own
proprietary license, unaffected by the above — for commercial
inquiries about the Arqit SKA-Platform™, reach out to the same
contact, **ettore.pulieri@tisparkle.com**.

Copyright (C) 2026 Sparkle SpA.

Open-source dependencies used by the packages above are listed, with
their licenses, in [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md).

## Contributing

External contributions to the six dual-licensed packages require
signing the [Contributor License Agreement](CLA.md) — this lets Sparkle
offer the commercial license without needing to re-clear rights on
every pull request. See `CLA.md` for why, and how to sign it (first
pull request only).

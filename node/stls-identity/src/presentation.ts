/**
 * presentation.ts
 * ---------------
 * 1:1 port of python/stls-identity/src/stls_identity/stls_id_presentation.py.
 *
 * Requestor-side construction of a VerifiablePresentation — the bundle
 * that actually travels with an A2A request. One VerifiablePresentation
 * can carry both an OperationalCredential and its Grantor's own
 * NetworkAuthorityCredential, signed once with the Requestor's own key.
 *
 * `IdentityPresenter`/`loadIdentityPresenter`/`loadDelegationPresenter`/
 * `identityChallengeHandlerFromEnv` (the keystore/credential-cache-backed
 * loaders) live in this same file, same as the Python module, but are
 * added once keystore.ts and credential-cache.ts exist — see this
 * file's later sections.
 */

import { signProofBoundPayload } from "./signing.js";
import {
  PRESENTATION_HEADER,
  type NetworkAuthorityCredential,
  type OperationalCredential,
  type PresentationProof,
  toPydanticIsoString,
  type VerifiablePresentation,
} from "./models.js";
import { currentVerificationMethod, domainAndPathToDid } from "./did.js";
import { IdentityKeystoreFactory } from "./keystore.js";
import { IdentityCredentialCacheFactory, OperationalCredentialCacheFactory } from "./credential-cache.js";
import { PostgresDIDDocumentStore } from "./postgres-store.js";

export interface BuildVerifiablePresentationArgs {
  holderDid: string;
  holderSigningKey: Uint8Array; // raw 32-byte Ed25519 private key / seed
  holderVerificationMethodId: string;
  credentials: (NetworkAuthorityCredential | OperationalCredential)[];
  challenge: string;
  now?: Date;
}

/**
 * Builds and signs a VerifiablePresentation.
 *
 * SECURITY: `challenge` (and the proof's other fields) MUST be part of
 * what gets signed, not appended afterward — otherwise anyone holding a
 * captured, validly-signed VP could overwrite `proof.challenge` with a
 * newly-issued one and replay it, no private key needed, since the
 * signature itself would never change. Mirrored exactly in
 * `Sentinel.verifyPresentationProof()` (verifier.ts) — both sides must
 * canonicalize the identical shape or every signature fails to verify.
 */
export function buildVerifiablePresentation(
  args: BuildVerifiablePresentationArgs,
): VerifiablePresentation {
  const now = args.now ?? new Date();

  const proof: PresentationProof = {
    type: "DataIntegrityProof",
    cryptosuite: "eddsa-jcs-2022",
    created: toPydanticIsoString(now),
    verificationMethod: args.holderVerificationMethodId,
    proofPurpose: "authentication",
    challenge: args.challenge,
    proofValue: "", // placeholder — cannot sign over its own value
  };

  const vp: VerifiablePresentation = {
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    type: ["VerifiablePresentation"],
    holder: args.holderDid,
    verifiableCredential: args.credentials,
    proof,
  };

  proof.proofValue = signProofBoundPayload(vp, args.holderSigningKey);
  return vp;
}

/**
 * Encodes a signed VerifiablePresentation for the wire (issue #15
 * gap #1): base64 of its JSON serialization, under PRESENTATION_HEADER —
 * the exact inverse of what RequestPresentationVerifier.verifyRequest()
 * decodes server-side (request-verifier.ts).
 */
export function attachIdentityPresentationHeader(
  vp: VerifiablePresentation,
): Record<string, string> {
  const encoded = Buffer.from(JSON.stringify(vp), "utf-8").toString("base64");
  return { [PRESENTATION_HEADER]: encoded };
}

// ---------------------------------------------------------------------------
// Requestor-side convenience: IdentityPresenter + the generalized loaders
// (issue #45/#51/#54). These depend on keystore.ts/credential-cache.ts,
// unlike the pure functions above.
// ---------------------------------------------------------------------------

/**
 * Requestor-side convenience: holds one agent's holder identity (DID,
 * signing key) and turns a server-issued challenge into ready-to-send
 * headers.
 *
 * Built to be passed directly as stls-a2a's `identityChallengeHandler`
 * hook — `presenter.onChallenge` matches that hook's
 * `(challenge: string) => Record<string, string> | Promise<Record<string, string>>`
 * shape exactly, so stls-a2a never needs to import stls-identity itself.
 *
 * CREDENTIAL FRESHNESS (issue #90): pass either `credentials` (a fixed
 * snapshot, signed on every challenge but never re-read after
 * construction) or `credentialRefresh` (a zero-arg function — sync or
 * async — invoked on EVERY onChallenge() call to re-resolve the
 * current credential(s)) — never both. A presenter built once and
 * kept alive for a whole process's lifetime (the common case: loaded
 * once, handed to a long-running agent/transport) MUST use
 * `credentialRefresh`, or a credential reissued later keeps being
 * presented in its original, stale form until the process restarts —
 * mirrors python/stls-identity's own fix (stls_id_presentation.py)
 * exactly. `loadIdentityPresenter()`/`loadDelegationPresenter()` below
 * both wire `credentialRefresh` by default — their underlying cache
 * lookups are themselves async (unlike the Python port's sync ones),
 * which is why onChallenge() below returns a Promise: stls-a2a/
 * stls-mcp's `identityChallengeHandler` hook already tolerates that
 * shape (`Record<string, string> | Promise<Record<string, string>>`),
 * so this is not a breaking change for any real caller.
 */
export class IdentityPresenter {
  private verificationMethodIdResolved = false;

  constructor(
    private readonly holderDid: string,
    private readonly holderSigningKey: Uint8Array,
    private holderVerificationMethodId: string,
    private readonly credentials?: (NetworkAuthorityCredential | OperationalCredential)[],
    private readonly credentialRefresh?: () =>
      | (NetworkAuthorityCredential | OperationalCredential)[]
      | null
      | Promise<(NetworkAuthorityCredential | OperationalCredential)[] | null>,
    /**
     * Resolves the CURRENT verification_method_id (issue #42) the
     * FIRST time onChallenge() actually runs — never at construction
     * time, typically plain module-import time with no event loop
     * available (see loadIdentityPresenter()'s own comment). Cached
     * after that for this presenter's whole lifetime: re-resolving on
     * every single challenge would be an extra Postgres round trip
     * per outbound A2A call for no benefit, since holderSigningKey
     * itself stays fixed for the process lifetime too (rotating the
     * actual signing key material still needs a restart, by design).
     * Resolving once, lazily, on first use is what makes a RESTART
     * actually pick up a rotation correctly. undefined result (not
     * configured, or no DID Document on record) falls back to
     * holderVerificationMethodId unchanged.
     */
    private readonly verificationMethodIdResolver?: () => Promise<string | undefined>,
  ) {
    if (credentials === undefined && credentialRefresh === undefined) {
      throw new Error("IdentityPresenter requires either credentials or credentialRefresh");
    }
  }

  /**
   * Builds a fresh VerifiablePresentation signed over `challenge` (a
   * new one every call — buildVerifiablePresentation() never reuses a
   * signature across challenges) and returns the header dict ready to
   * merge into a request.
   *
   * When built with `credentialRefresh` (issue #90), re-resolves the
   * credential(s) to present FROM SCRATCH on every call — throws if
   * they've disappeared entirely (revoked with nothing reissued yet)
   * rather than silently presenting nothing or a stale copy.
   */
  async onChallenge(challenge: string): Promise<Record<string, string>> {
    const credentials = this.credentialRefresh !== undefined ? await this.credentialRefresh() : this.credentials;
    if (credentials === null || credentials === undefined || credentials.length === 0) {
      throw new Error(
        `${this.holderDid} has no identity credential available to present right now ` +
          "(revoked and not yet reissued?) — cannot answer this challenge.",
      );
    }
    if (this.verificationMethodIdResolver !== undefined && !this.verificationMethodIdResolved) {
      const resolved = await this.verificationMethodIdResolver();
      if (resolved !== undefined) {
        this.holderVerificationMethodId = resolved;
      }
      this.verificationMethodIdResolved = true;
    }
    const vp = buildVerifiablePresentation({
      holderDid: this.holderDid,
      holderSigningKey: this.holderSigningKey,
      holderVerificationMethodId: this.holderVerificationMethodId,
      credentials,
      challenge,
    });
    return attachIdentityPresentationHeader(vp);
  }
}

export interface LoadIdentityPresenterOptions {
  governingAuthorityHost: string;
  /**
   * The CURRENT verification method id to present with, if the caller
   * already knows it (e.g. via currentVerificationMethod() on this
   * agent's own DIDDocument, resolved separately — this function
   * never touches DIDDocumentStoreBase itself). Omitted (the common
   * case): resolved automatically and lazily instead, the first time
   * the returned presenter's onChallenge() actually runs (see
   * IdentityPresenter's own comment and
   * resolveCurrentVerificationMethodId()) — correct even right after
   * this agent's key has been rotated, as long as IDENTITY_PG_DSN is
   * configured; degrades gracefully to the "{holderDid}#key-1"
   * default otherwise, identical to this option's old behavior.
   */
  verificationMethodId?: string;
}

/**
 * Loads an already-bootstrapped-and-issued agent's identity as an
 * IdentityPresenter — any Requestor that already has a signing key in
 * IdentityKeystoreFactory and a cached credential in
 * IdentityCredentialCacheFactory can load itself with this one call,
 * instead of hand-rolling key/credential/DID resolution per agent.
 *
 * Returns null if the agent has no signing key yet, or no cached
 * credential yet — the caller's own identityChallengeHandler should
 * then stay unconfigured, same off-by-default posture as not setting
 * one at all.
 *
 * CREDENTIAL FRESHNESS (issue #90): the returned IdentityPresenter
 * does NOT freeze the credential found here — it re-reads
 * IdentityCredentialCacheFactory on every onChallenge() call (see
 * IdentityPresenter's own comment), so a credential reissued or
 * revoked-then-reissued later is picked up live by a presenter built
 * once at process startup, no restart required. Only this function's
 * existence check above (and the key/DID it resolves) happens once.
 */
export async function loadIdentityPresenter(
  agentId: string,
  options: LoadIdentityPresenterOptions,
): Promise<IdentityPresenter | null> {
  const keystore = IdentityKeystoreFactory.build();
  const holderKey = await keystore.get(agentId);
  if (holderKey === null) {
    return null;
  }

  const cache = IdentityCredentialCacheFactory.build();
  const credential = await cache.get(agentId);
  if (credential === null) {
    return null;
  }

  const holderDid = domainAndPathToDid(options.governingAuthorityHost, "agents", agentId);
  return new IdentityPresenter(
    holderDid,
    holderKey,
    options.verificationMethodId ?? `${holderDid}#key-1`,
    undefined,
    async () => {
      const current = await IdentityCredentialCacheFactory.build().get(agentId);
      return current !== null ? [current] : null;
    },
    options.verificationMethodId === undefined
      ? () => resolveCurrentVerificationMethodId(agentId)
      : undefined,
  );
}

export interface LoadDelegationPresenterOptions {
  governingAuthorityHost: string;
  /** Same meaning as LoadIdentityPresenterOptions's own field — omitted (the common case), resolved automatically and lazily on first use instead of defaulting to the stale "{holderDid}#key-1" (issue #42). */
  verificationMethodId?: string;
}

/**
 * Loads an already-received Operational Credential (a delegation) as
 * a ready-to-present IdentityPresenter — for a Requestor presenting a
 * delegated permission instead of its own plain identity.
 *
 * Deliberately does NOT resolve `grantorIdentityCredential` itself —
 * the Requestor must already have it (e.g. via a cached copy fetched
 * from whichever platform issued the delegation). This mirrors
 * node/stls-identity's delegation.ts validation posture: the Grantor's
 * identity is always a separately-supplied piece of data, never
 * auto-resolved by this package.
 *
 * Returns null if agentId has no signing key yet, or no cached
 * Operational Credential under operationalCredentialId.
 *
 * CREDENTIAL FRESHNESS (issue #90): the returned IdentityPresenter
 * re-reads OperationalCredentialCacheFactory for
 * operationalCredentialId on every onChallenge() call, same as
 * loadIdentityPresenter() above — a reissued delegation is picked up
 * live, no restart required. `grantorIdentityCredential` is NOT
 * refreshed (by design, see above: it's the caller's own
 * responsibility, never resolved by this package) — if the Grantor's
 * own credential is reissued or rotated, the caller must build a new
 * presenter with the updated value.
 */
export async function loadDelegationPresenter(
  agentId: string,
  operationalCredentialId: string,
  grantorIdentityCredential: NetworkAuthorityCredential,
  options: LoadDelegationPresenterOptions,
): Promise<IdentityPresenter | null> {
  const keystore = IdentityKeystoreFactory.build();
  const holderKey = await keystore.get(agentId);
  if (holderKey === null) {
    return null;
  }

  const cache = OperationalCredentialCacheFactory.build();
  const operationalCredential = await cache.get(agentId, operationalCredentialId);
  if (operationalCredential === null) {
    return null;
  }

  const holderDid = domainAndPathToDid(options.governingAuthorityHost, "agents", agentId);
  return new IdentityPresenter(
    holderDid,
    holderKey,
    options.verificationMethodId ?? `${holderDid}#key-1`,
    undefined,
    async () => {
      const current = await OperationalCredentialCacheFactory.build().get(agentId, operationalCredentialId);
      return current !== null ? [current, grantorIdentityCredential] : null;
    },
    options.verificationMethodId === undefined
      ? () => resolveCurrentVerificationMethodId(agentId)
      : undefined,
  );
}

/**
 * Resolves `agentId`'s CURRENT verification_method_id from its own DID
 * Document (Postgres) — issue #42. 1:1 port of Python's
 * `resolve_current_verification_method_id()` — see that function's own
 * docstring for the full rationale (generalizes the pattern first
 * written ad hoc for
 * samples/server/sofia-admin/server/grantor_agent/tools_delegation.py's
 * `_get_delegation_manager()`).
 *
 * Returns undefined — never a fallback string — if `pgDsnEnvVar`
 * (default: `IDENTITY_PG_DSN`) is unset, or if `agentId` has no DID
 * Document on record yet; a warning is logged in both cases, and the
 * caller falls back to the `${holderDid}#key-1` default.
 *
 * Must be awaited from inside a real, already-running event loop —
 * never at plain module-import time, which has none. In practice this
 * is called automatically, exactly once per presenter and lazily (on
 * the first real `onChallenge()`, which always has a loop), by
 * `loadIdentityPresenter()`/`loadDelegationPresenter()` via
 * `IdentityPresenter`'s own `verificationMethodIdResolver` — most
 * callers never need to call this function directly at all.
 */
export async function resolveCurrentVerificationMethodId(
  agentId: string,
  options: { pgDsnEnvVar?: string } = {},
): Promise<string | undefined> {
  const pgDsnEnvVar = options.pgDsnEnvVar ?? "IDENTITY_PG_DSN";
  const dsn = (process.env[pgDsnEnvVar] ?? "").trim();
  if (!dsn) {
    console.warn(
      `${JSON.stringify(agentId)}: ${pgDsnEnvVar} is not set — cannot resolve this agent's ` +
        "CURRENT verification_method_id from its DID Document. Falling back to the " +
        "'${holderDid}#key-1' default, which is WRONG if this agent's key has ever been " +
        "rotated (issue #42).",
    );
    return undefined;
  }

  const didStore = new PostgresDIDDocumentStore({ dsn });
  const document = await didStore.get(agentId);
  if (document === null) {
    console.warn(
      `${JSON.stringify(agentId)} has no DID Document on record (${pgDsnEnvVar}=${JSON.stringify(dsn)}) — ` +
        "falling back to the '${holderDid}#key-1' default verification_method_id, which is " +
        "WRONG if this agent's key has ever been rotated (issue #42).",
    );
    return undefined;
  }

  return currentVerificationMethod(document).id;
}

export interface IdentityChallengeHandlerFromEnvOptions {
  agentIdEnvVar?: string;
  hostEnvVar?: string;
}

/**
 * One-call wiring for stls-a2a's `identityChallengeHandler`, entirely
 * driven by environment variables — no per-agent boilerplate needed
 * in the caller.
 *
 * `agentIdEnvVar` unset (default: `IDENTITY_AGENT_ID`) means "this
 * process presents no identity" — returns undefined, same
 * off-by-default posture as every other piece of issue #15/#45:
 * setting ONE env var is what turns identity presentation on.
 *
 * stls-a2a itself never calls this and never imports stls-identity —
 * the caller imports stls-identity, calls this, and passes the result
 * into stls-a2a's already-generic, duck-typed parameter.
 *
 * Throws if `agentIdEnvVar` is set but `hostEnvVar` isn't — a
 * half-configured identity is worse than none, fail loudly rather
 * than silently presenting nothing.
 *
 * KEY ROTATION (issue #42): called once, at whatever time the caller
 * awaits it (typically module-load time) — there is no event loop
 * available yet to resolve this agent's CURRENT verificationMethodId
 * from its DID Document right away. That resolution instead happens
 * automatically and lazily, INSIDE the returned presenter, the first
 * time its onChallenge() actually runs (always from inside a real
 * async call) — see loadIdentityPresenter()'s and IdentityPresenter's
 * own comments. Nothing else needs to resolve or wire anything: this
 * function, and every caller of it, stays exactly as simple as
 * before this fix. Signing-KEY rotation itself (as opposed to the
 * verificationMethodId label) still requires a process restart, by
 * design — see issue #42's own comment thread for why.
 */
export async function identityChallengeHandlerFromEnv(
  options: IdentityChallengeHandlerFromEnvOptions = {},
): Promise<((challenge: string) => Promise<Record<string, string>>) | undefined> {
  const agentIdEnvVar = options.agentIdEnvVar ?? "IDENTITY_AGENT_ID";
  const hostEnvVar = options.hostEnvVar ?? "GOVERNING_AUTHORITY_HOST";

  const agentId = (process.env[agentIdEnvVar] ?? "").trim();
  if (!agentId) {
    return undefined;
  }

  const host = (process.env[hostEnvVar] ?? "").trim();
  if (!host) {
    throw new Error(
      `${agentIdEnvVar}=${JSON.stringify(agentId)} is set but ${hostEnvVar} is not — ` +
        "both are required to resolve this agent's own DID.",
    );
  }

  const presenter = await loadIdentityPresenter(agentId, { governingAuthorityHost: host });
  return presenter ? presenter.onChallenge.bind(presenter) : undefined;
}

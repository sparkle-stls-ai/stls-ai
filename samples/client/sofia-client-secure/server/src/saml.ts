import { SAML, type Profile } from '@node-saml/node-saml';
import { config } from './config';

// Constructed once, lazily, only when actually used (AUTH_MODE=saml): building it
// eagerly at import time would throw at startup in every other auth mode, since the
// SAML_* env vars are only required (config.ts's requiredForSaml()) in that mode.
let instance: SAML | null = null;

export function getSaml(): SAML {
  if (!instance) {
    instance = new SAML({
      idpCert: config.SAML_IDP_CERT,
      entryPoint: config.SAML_IDP_ENTRY_POINT,
      idpIssuer: config.SAML_IDP_ISSUER || undefined,
      issuer: config.SAML_SP_ENTITY_ID,
      callbackUrl: config.SAML_SP_CALLBACK_URL,
      wantAssertionsSigned: true,
    });
  }
  return instance;
}

// node-saml's Profile carries NameID/issuer plus every asserted <Attribute> as an
// arbitrary top-level key (see its own index.d.ts). Pass all of it through verbatim
// as the "profile" object attached to agent calls — same "transported by identity,
// interpreted downstream" principle already used for OperationalCredential scope —
// rather than hand-picking which attributes matter here.
export function profileToAttributes(profile: Profile): Record<string, unknown> {
  const { getAssertionXml, getAssertion, getSamlResponseXml, ...attributes } = profile;
  return attributes;
}

/**
 * Server-side {@code /stls/handshake} request/response flow
 * ({@link ai.stls.core.handshake.Handshake#performHandshake}) and the
 * client-side proof check
 * ({@link ai.stls.core.handshake.Handshake#verifyHandshakeProof}).
 *
 * Port of python/stls-core's stls_core_handshake.py and node/stls-core's
 * handshake.ts.
 *
 * Not yet ported:
 * - the PQC handshake variant (stls_core_handshake_pqc.py /
 *   handshake-pqc.ts) — depends on ai.stls.core.providers.pqc, not
 *   ported either.
 * - the client-side handshake driver with HTTP transport and
 *   session-expiry retry (stls_core_client_handshake.py /
 *   client-handshake.ts) — this package only has the pieces that don't
 *   need an HTTP client: building a request, running the server side
 *   against a {@link ai.stls.core.providers.KeySessionProvider}, and
 *   verifying a response's proof.
 *
 * This is where Spring Boot issue #94's {@code /stls/handshake}
 * {@code @RestController} and the client-side
 * {@code ClientHttpRequestInterceptor}/{@code ExchangeFilterFunction}
 * will plug in — but that wiring belongs to a Spring-specific module,
 * not here; this package stays framework-agnostic like its Python/Node
 * counterparts.
 */
package ai.stls.core.handshake;

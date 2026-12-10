/**
 * Server-side {@code /stls/handshake} and {@code /stls/pqc/handshake}
 * request/response flows
 * ({@link ai.stls.core.handshake.Handshake#performHandshake},
 * {@link ai.stls.core.handshake.HandshakePqc#performPqcHandshake}) and
 * the client-side proof checks
 * ({@link ai.stls.core.handshake.Handshake#verifyHandshakeProof},
 * {@link ai.stls.core.handshake.HandshakePqc#verifyPqcHandshakeProof}).
 *
 * Port of python/stls-core's stls_core_handshake.py /
 * stls_core_handshake_pqc.py and node/stls-core's handshake.ts /
 * handshake-pqc.ts.
 *
 * Not yet ported: the client-side handshake driver with HTTP transport
 * and session-expiry retry (stls_core_client_handshake.py /
 * client-handshake.ts) — this package only has the pieces that don't
 * need an HTTP client: building a request, running the server side,
 * and verifying a response's proof.
 *
 * This is where Spring Boot issue #94's {@code /stls/handshake}
 * {@code @RestController} and the client-side
 * {@code ClientHttpRequestInterceptor}/{@code ExchangeFilterFunction}
 * will plug in — but that wiring belongs to a Spring-specific module,
 * not here; this package stays framework-agnostic like its Python/Node
 * counterparts.
 */
package ai.stls.core.handshake;

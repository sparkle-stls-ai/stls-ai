/**
 * Not yet ported. Target: the server-side {@code /stls/handshake} and
 * {@code /stls/pqc/handshake} request/response flow (proof-of-possession
 * via {@link ai.stls.core.crypto.HandshakeProof}), plus the client-side
 * handshake driver.
 *
 * Port from:
 * - python/stls-core/src/stls_core/stls_core_handshake.py and
 *   stls_core_handshake_pqc.py (server side)
 * - python/stls-core/src/stls_core/stls_core_client_handshake.py
 *   (client side, with session-expiry/identity-challenge retry)
 * - node/stls-core/src/handshake.ts, handshake-pqc.ts, client-handshake.ts
 *
 * This is where Spring Boot issue #94's
 * {@code /stls/handshake} {@code @RestController} and the client-side
 * {@code ClientHttpRequestInterceptor}/{@code ExchangeFilterFunction}
 * will plug in — but that wiring belongs to a Spring-specific module,
 * not here; this package stays framework-agnostic like its Python/Node
 * counterparts.
 */
package ai.stls.core.handshake;

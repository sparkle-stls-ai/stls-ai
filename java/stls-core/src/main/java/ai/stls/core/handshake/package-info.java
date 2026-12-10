/**
 * Server-side {@code /stls/handshake} and {@code /stls/pqc/handshake}
 * request/response flows
 * ({@link ai.stls.core.handshake.Handshake#performHandshake},
 * {@link ai.stls.core.handshake.HandshakePqc#performPqcHandshake}), the
 * client-side proof checks
 * ({@link ai.stls.core.handshake.Handshake#verifyHandshakeProof},
 * {@link ai.stls.core.handshake.HandshakePqc#verifyPqcHandshakeProof}),
 * and the client-side HTTP driver
 * ({@link ai.stls.core.handshake.ClientHandshake#performClientHandshake},
 * {@link ai.stls.core.handshake.ClientHandshake#performPqcClientHandshake})
 * built on {@code java.net.http.HttpClient} (JDK 11+, no extra
 * dependency) plus {@link ai.stls.core.httpretry.HttpRetry}.
 *
 * Port of python/stls-core's stls_core_handshake.py /
 * stls_core_handshake_pqc.py / stls_core_client_handshake.py and
 * node/stls-core's handshake.ts / handshake-pqc.ts / client-handshake.ts.
 *
 * Note: the Python/Node client-handshake only retries transient HTTP
 * failures (via httpretry); it does not retry on session expiry — that
 * logic, where it exists, lives one layer up (e.g. stls_a2a's
 * STLSHttpxTransport), out of scope for stls-core itself.
 *
 * This is where Spring Boot issue #94's {@code /stls/handshake}
 * {@code @RestController} and the client-side
 * {@code ClientHttpRequestInterceptor}/{@code ExchangeFilterFunction}
 * will plug in — but that wiring belongs to a Spring-specific module,
 * not here; this package stays framework-agnostic like its Python/Node
 * counterparts.
 */
package ai.stls.core.handshake;

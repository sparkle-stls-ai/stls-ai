/**
 * Not yet ported. Target: the client-handshake HTTP retry helper —
 * retries only a connection error or an HTTP 502/503/504, never a 4xx
 * or any other 5xx.
 *
 * Port from:
 * - python/stls-core/src/stls_core/stls_core_http_retry.py
 * - node/stls-core/src/http-retry.ts
 *
 * Same env vars to preserve: {@code STLS_HTTP_RETRY_ATTEMPTS} (default
 * 2) and {@code STLS_HTTP_RETRY_BACKOFF_SECONDS} (default 1.0, linear
 * backoff).
 */
package ai.stls.core.httpretry;

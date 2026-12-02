/**
 * http-retry.ts
 * --------------
 * Shared retry policy for stls-core's fetch-based HTTP calls — today,
 * the client-side STLS handshake (client-handshake.ts), for both
 * base/arqit_py and PQC. Port of
 * python/stls-core/src/stls_core/stls_core_http_retry.py — same env
 * vars, same transient-failure definition: a thrown connection error,
 * or an HTTP 502/503/504 response — the signature of a target still
 * cold-starting (e.g. a Cloud Run instance scaled to zero). Never
 * retries a 4xx or any other 5xx — those aren't "come back in a
 * second" errors.
 */

const RETRYABLE_STATUS_CODES = new Set([502, 503, 504]);

function envPositiveInt(name: string, def: number): number {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === "") return def;
  const value = Number.parseInt(raw, 10);
  if (!Number.isFinite(value) || value < 0) {
    console.warn(`Invalid ${name}=${raw} (expected a non-negative integer) — using ${def}`);
    return def;
  }
  return value;
}

function envPositiveFloat(name: string, def: number): number {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === "") return def;
  const value = Number.parseFloat(raw);
  if (!Number.isFinite(value) || value <= 0) {
    console.warn(`Invalid ${name}=${raw} (expected a positive number of seconds) — using ${def}`);
    return def;
  }
  return value;
}

/** Extra attempts after the first one. 0 disables retrying entirely. */
export const HTTP_RETRY_ATTEMPTS = envPositiveInt("STLS_HTTP_RETRY_ATTEMPTS", 2);
/** Linear backoff unit: the Nth retry waits N * this many seconds. */
export const HTTP_RETRY_BACKOFF_SECONDS = envPositiveFloat("STLS_HTTP_RETRY_BACKOFF_SECONDS", 1.0);

function sleep(seconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, seconds * 1000));
}

export interface RequestWithRetryOptions {
  operation?: string;
  attempts?: number;
  backoffSeconds?: number;
}

/**
 * Calls sendFn() — one full HTTP attempt, e.g. `() => fetch(url, init)` —
 * and retries it on a transient failure: a thrown error (connection
 * failure) or a 502/503/504 response.
 *
 * Returns the final Response as-is, whatever its status — never
 * throws for a non-2xx response itself, so a caller that needs to
 * branch on a specific status (e.g. 401) keeps full control.
 */
export async function requestWithRetry(
  sendFn: () => Promise<Response>,
  options: RequestWithRetryOptions = {},
): Promise<Response> {
  const operation = options.operation ?? "request";
  const attempts = options.attempts ?? HTTP_RETRY_ATTEMPTS;
  const backoff = options.backoffSeconds ?? HTTP_RETRY_BACKOFF_SECONDS;
  let lastError: unknown;

  for (let attempt = 0; attempt <= attempts; attempt++) {
    let response: Response;
    try {
      response = await sendFn();
    } catch (exc) {
      lastError = exc;
      if (attempt === attempts) throw exc;
      const delay = backoff * (attempt + 1);
      console.warn(
        `${operation}: transient connect failure (${(exc as Error).message}), ` +
          `retry ${attempt + 1}/${attempts} in ${delay.toFixed(1)}s`,
      );
      await sleep(delay);
      continue;
    }

    if (!RETRYABLE_STATUS_CODES.has(response.status) || attempt === attempts) {
      return response;
    }
    const delay = backoff * (attempt + 1);
    console.warn(
      `${operation}: transient status ${response.status}, retry ${attempt + 1}/${attempts} in ${delay.toFixed(1)}s`,
    );
    await sleep(delay);
  }
  throw lastError; // unreachable — the loop above always returns or throws first
}

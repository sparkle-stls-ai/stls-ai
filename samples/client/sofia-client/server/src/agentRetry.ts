// ---------------------------------------------------------------------------
// Bounded retry for calls to agents that may be cold-starting (Cloud Run).
//
// Only failures where the agent cannot have processed the request are retried:
// HTTP 503 and "connection refused". Anything else (502, 504, 500, 4xx,
// timeouts, other network errors) is returned to the caller at once, so a
// message is never executed twice.
//
// Retries are capped both in number (RETRY_DELAYS_MS) and in time
// (RETRY_BUDGET_MS): no new attempt is scheduled past the deadline.
// ---------------------------------------------------------------------------
import { setTimeout as sleep } from 'timers/promises';

export const RETRY_DELAYS_MS = [1_000, 2_000, 4_000, 8_000];
export const RETRY_BUDGET_MS = 30_000;

function isConnectionRefused(err: unknown): boolean {
  const cause = (err as { cause?: { code?: string } } | undefined)?.cause;
  return cause?.code === 'ECONNREFUSED';
}

// `signal` aborts both the in-flight attempt and any pending wait.
export async function fetchAgentWithRetry(
  url: string,
  init: RequestInit,
  signal: AbortSignal,
  deadline: number,
  label: string,
): Promise<Response> {
  for (let retry = 0; ; retry++) {
    const delay = RETRY_DELAYS_MS[retry];
    const canRetry = () => delay !== undefined && Date.now() + delay < deadline;
    let reason: string;
    try {
      const res = await fetch(url, { ...init, signal });
      if (res.status !== 503 || !canRetry()) return res;
      await res.body?.cancel().catch(() => { /* nothing to release */ });
      reason = 'status=503';
    } catch (err) {
      if (signal.aborted || !isConnectionRefused(err) || !canRetry()) throw err;
      reason = 'connection refused';
    }
    console.warn(`[proxy] ${label} retry ${retry + 1}/${RETRY_DELAYS_MS.length} in ${delay}ms (${reason})`);
    await sleep(delay, undefined, { signal });
  }
}

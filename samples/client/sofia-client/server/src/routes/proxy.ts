import { Router, Request, Response } from 'express';
import { setTimeout as sleep } from 'timers/promises';
import { fetchAgentWithRetry, RETRY_BUDGET_MS } from '../agentRetry';
import { pool } from '../db';
import { requireAuth } from '../middleware/requireAuth';
import { config } from '../config';
import type { SfAgentConfig, SfAgentAccess } from '../types';

const router = Router();

// ---------------------------------------------------------------------------
// RPC URL cache
// sf_agents_config stores the agent BASE URL (e.g. http://localhost:8013).
// The actual JSON-RPC endpoint is card.url from /.well-known/agent.json.
// We resolve it once and cache for 5 minutes to avoid a round-trip on every message.
// ---------------------------------------------------------------------------
interface RpcCacheEntry { rpcUrl: string; cachedAt: number }
const rpcUrlCache = new Map<string, RpcCacheEntry>();
const RPC_CACHE_TTL_MS = 5 * 60 * 1000;
const RPC_CARD_TIMEOUT_MS = 5_000;
const RPC_CARD_ROUNDS = 2;
const RPC_CARD_ROUND_DELAY_MS = 1_000;
const CARD_TIMEOUT_MS = 10_000;
const CARD_PATHS = ['/.well-known/agent.json', '/.well-known/agent-card.json'];

// Statuses (besides network errors and timeouts) that mean "not ready yet",
// as opposed to "this agent has no card".
const isTransientStatus = (status: number) => status >= 500 || status === 429;

// Controller that fires when the client goes away, so that pending agent calls
// and retry waits stop immediately.
function abortOnClientClose(res: Response): AbortController {
  const controller = new AbortController();
  res.on('close', () => controller.abort());
  if (res.destroyed) controller.abort();
  return controller;
}

async function resolveRpcUrl(baseUrl: string, apiKey: string | null, signal: AbortSignal): Promise<string> {
  const cached = rpcUrlCache.get(baseUrl);
  if (cached && Date.now() - cached.cachedAt < RPC_CACHE_TTL_MS) {
    return cached.rpcUrl;
  }

  const base = baseUrl.replace(/\/+$/, '');
  const headers: Record<string, string> = {};
  if (apiKey) headers['X-API-Key'] = apiKey;

  // A second round only if the first one failed in a way that may be temporary.
  for (let round = 1; round <= RPC_CARD_ROUNDS; round++) {
    let transient = false;
    for (const path of CARD_PATHS) {
      if (signal.aborted) throw new Error('Request aborted');
      const attempt = new AbortController();
      const abortAttempt = () => attempt.abort();
      const timer = setTimeout(abortAttempt, RPC_CARD_TIMEOUT_MS);
      signal.addEventListener('abort', abortAttempt, { once: true });
      try {
        const r = await fetch(`${base}${path}`, { headers, signal: attempt.signal });
        if (r.ok) {
          const card = await r.json() as Record<string, unknown>;
          const rpcUrl = (card['url'] as string | undefined) ?? baseUrl;
          // Log-only: the card decides where requests (and the X-API-Key) go.
          try {
            if (new URL(rpcUrl).host !== new URL(baseUrl).host) {
              console.warn(`[proxy] agent card url host differs from configured url: configured=${new URL(baseUrl).host} card=${new URL(rpcUrl).host}`);
            }
          } catch { /* unparsable URL — nothing to compare */ }
          rpcUrlCache.set(baseUrl, { rpcUrl, cachedAt: Date.now() });
          return rpcUrl;
        }
        if (isTransientStatus(r.status)) transient = true;
      } catch {
        // agent card not available — fall through to next path or fallback
        transient = true;
      } finally {
        clearTimeout(timer);
        signal.removeEventListener('abort', abortAttempt);
      }
    }
    if (!transient || round === RPC_CARD_ROUNDS) break;
    await sleep(RPC_CARD_ROUND_DELAY_MS, undefined, { signal });
  }

  // Agent card not found: use the base URL as-is but do NOT cache — the agent may
  // still be starting up and its card could become available on the next request.
  return baseUrl;
}

// ---------------------------------------------------------------------------
// Inject user/caller metadata into the A2A JSON-RPC payload.
//
// App mode   → user_id = caller_user_id, app_name, profile = caller_profile
// User mode  → user_id = login user_id, profile from sf_agents_access
// None mode  → nothing injected (userId will be undefined)
// ---------------------------------------------------------------------------
function injectMetadata(
  payload: Record<string, unknown>,
  userId: string | undefined,
  profile: Record<string, unknown> | null | undefined,
  appName: string | null | undefined,
): Record<string, unknown> {
  if (!userId) return payload;

  const params = (payload.params ?? {}) as Record<string, unknown>;
  const message = (params.message ?? {}) as Record<string, unknown>;
  // Identity fields are server-owned: drop anything the client put there so it
  // can't spoof a profile/app when the session has none.
  const {
    user_id: _uid, app_name: _app, profile: _prof,
    ...existing
  } = (message.metadata ?? {}) as Record<string, unknown>;

  return {
    ...payload,
    params: {
      ...params,
      message: {
        ...message,
        metadata: {
          ...existing,
          user_id: userId,
          ...(appName  ? { app_name: appName }  : {}),
          ...(profile  ? { profile }             : {}),
        },
      },
    },
  };
}

// ---------------------------------------------------------------------------
// Resolve agent config + access for the requesting session.
//
// App mode:
//   - access check uses appAuthUserId (the sf_user credential)
//   - profile comes from the session (caller_profile supplied by the app)
//
// User mode:
//   - access check uses userId (login user_id)
//   - profile comes from sf_agents_access row for that user + agent
//
// None mode:
//   - no access check, no profile
// ---------------------------------------------------------------------------
async function resolveAgent(agentName: string, req: Request): Promise<{
  url: string;
  apiKey: string | null;
  profile: Record<string, unknown> | null;
  appName: string | null;
} | null> {
  const configRow = await pool.query<SfAgentConfig>(
    'SELECT url, api_key FROM sf_agents_config WHERE agent_name = $1',
    [agentName]
  );
  if (!configRow.rows.length) return null;

  const { url, api_key } = configRow.rows[0];
  let profile: Record<string, unknown> | null = null;
  const appName: string | null = req.session.appName ?? null;

  if (config.AUTH_MODE === 'app' || config.AUTH_MODE === 'saml') {
    // Access check uses caller_user_id/NameID (session.userId).
    // Profile comes from the session (caller_profile supplied by the calling
    // app, or every attribute the IdP asserted for saml mode).
    const userId = req.session.userId;
    if (userId) {
      const accessRow = await pool.query(
        'SELECT 1 FROM sf_agents_access WHERE agent_name = $1 AND user_id = $2',
        [agentName, userId]
      );
      if (!accessRow.rows.length) return null;
    }
    profile = req.session.profile ?? null;

  } else if (config.AUTH_MODE === 'user') {
    // Access check uses login user_id (session.userId).
    // Profile comes from sf_agents_access for that user + agent.
    const userId = req.session.userId;
    if (!userId) return null;
    const accessRow = await pool.query<SfAgentAccess>(
      'SELECT profile FROM sf_agents_access WHERE agent_name = $1 AND user_id = $2',
      [agentName, userId]
    );
    if (!accessRow.rows.length) return null;
    profile = accessRow.rows[0].profile;
  }
  // AUTH_MODE === 'none': skip all checks

  return { url, apiKey: api_key, profile, appName };
}

// ---------------------------------------------------------------------------
// POST /api/proxy/send  — non-streaming
// Body: { agentName: string; payload: Record<string, unknown> }
// ---------------------------------------------------------------------------
router.post('/send', requireAuth, async (req: Request, res: Response): Promise<void> => {
  const { agentName, payload } = req.body as {
    agentName?: string;
    payload?: Record<string, unknown>;
  };

  if (!agentName || !payload) {
    res.status(400).json({ error: 'agentName and payload are required' });
    return;
  }

  const controller = abortOnClientClose(res);
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const agent = await resolveAgent(agentName, req);
    if (!agent) {
      res.status(config.AUTH_MODE !== 'none' ? 403 : 404).json({ error: 'Agent not found or access denied' });
      return;
    }

    const retryDeadline = Date.now() + RETRY_BUDGET_MS;
    const rpcUrl = await resolveRpcUrl(agent.url, agent.apiKey, controller.signal);
    const enriched = injectMetadata(payload, req.session.userId, agent.profile, agent.appName);
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (agent.apiKey) headers['X-API-Key'] = agent.apiKey;

    // 3 min — agent must respond within this time (retries included)
    timer = setTimeout(() => {
      const err = new Error('Agent did not respond in time');
      err.name = 'TimeoutError';
      controller.abort(err);
    }, 180_000);
    const upstream = await fetchAgentWithRetry(rpcUrl, {
      method: 'POST',
      headers,
      body: JSON.stringify(enriched),
    }, controller.signal, retryDeadline, `send agent=${agentName}`);

    const body = await upstream.json();
    res.status(upstream.status).json(body);
  } catch (err) {
    if (res.destroyed) return; // client gone — nobody to answer
    console.error('[proxy] send error:', err);
    // The abort reason is checked: an aborted retry wait throws a plain AbortError.
    const isTimeout = (controller.signal.reason as Error | undefined)?.name === 'TimeoutError';
    res.status(isTimeout ? 504 : 502).json({ error: isTimeout ? 'Agent did not respond in time' : err instanceof Error ? err.message : 'Upstream error' });
  } finally {
    clearTimeout(timer);
  }
});

// ---------------------------------------------------------------------------
// POST /api/proxy/stream  — SSE streaming relay
// Body: { agentName: string; payload: Record<string, unknown> }
// ---------------------------------------------------------------------------
router.post('/stream', requireAuth, async (req: Request, res: Response): Promise<void> => {
  const { agentName, payload } = req.body as {
    agentName?: string;
    payload?: Record<string, unknown>;
  };

  if (!agentName || !payload) {
    res.status(400).json({ error: 'agentName and payload are required' });
    return;
  }

  // Shared by client disconnect, fetch/retries and watchdogs.
  const controller = abortOnClientClose(res);
  let connectTimer: ReturnType<typeof setTimeout> | undefined;
  try {
    const agent = await resolveAgent(agentName, req);
    if (!agent) {
      res.status(config.AUTH_MODE !== 'none' ? 403 : 404).json({ error: 'Agent not found or access denied' });
      return;
    }

    const retryDeadline = Date.now() + RETRY_BUDGET_MS;
    const rpcUrl = await resolveRpcUrl(agent.url, agent.apiKey, controller.signal);
    const enriched = injectMetadata(payload, req.session.userId, agent.profile, agent.appName);
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      Accept: 'text/event-stream',
    };
    if (agent.apiKey) headers['X-API-Key'] = agent.apiKey;

    // CONNECT_TIMEOUT_MS : max time to receive the first byte from the agent (retries included).
    // NO_DATA_TIMEOUT_MS : if the stream goes silent for this long, we abort.
    const CONNECT_TIMEOUT_MS = 180_000;
    const NO_DATA_TIMEOUT_MS = 180_000;

    connectTimer = setTimeout(() => controller.abort(new Error('Agent connection timeout')), CONNECT_TIMEOUT_MS);

    let noDataTimer: ReturnType<typeof setTimeout> | null = null;
    const resetNoDataTimer = () => {
      if (noDataTimer) clearTimeout(noDataTimer);
      noDataTimer = setTimeout(() => controller.abort(new Error('Agent stream stalled')), NO_DATA_TIMEOUT_MS);
    };

    const startedAt = Date.now();
    const elapsedS = () => ((Date.now() - startedAt) / 1000).toFixed(1);
    console.log(`[proxy] stream start agent=${agentName}`);

    const upstream = await fetchAgentWithRetry(rpcUrl, {
      method: 'POST',
      headers,
      body: JSON.stringify(enriched),
    }, controller.signal, retryDeadline, `stream agent=${agentName}`);
    clearTimeout(connectTimer); // first byte received — cancel connect timeout

    if (!upstream.ok || !upstream.body) {
      if (noDataTimer) clearTimeout(noDataTimer);
      console.error(`[proxy] stream upstream error agent=${agentName} status=${upstream.status} elapsed=${elapsedS()}s`);
      // Use 502 so the client can distinguish "agent returned an error" from
      // "proxy route not found" (which would be a real 404 from this server).
      res.status(502).json({ error: `Agent returned ${upstream.status}` });
      return;
    }

    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders();

    let bytesForwarded = 0;
    let chunkCount = 0;
    let endedNormally = false;

    // Heartbeat so a stuck/long-running stream is visible in logs while it's
    // still in flight, not just after the fact — makes it possible to tell an
    // app-level timeout (connect/no-data, logged separately below) apart from
    // an external cutoff (LB/Cloud Run/proxy) that kills the connection with
    // no error surfaced to this handler at all.
    const heartbeat = setInterval(() => {
      console.log(`[proxy] stream heartbeat agent=${agentName} elapsed=${elapsedS()}s chunks=${chunkCount} bytes=${bytesForwarded}`);
    }, 30_000);

    const reader = upstream.body.getReader();
    // res (not req): since Node 16 the request's 'close' fires once the body has
    // been read, so a listener added here never saw the client disconnecting.
    res.on('close', () => {
      reader.cancel().catch(() => { /* already finished/errored */ });
      if (!endedNormally) {
        // Fires on any premature close: client navigated away, but also on a
        // silent cutoff imposed by something in front of this server (load
        // balancer / Cloud Run request timeout / reverse proxy idle timeout)
        // that isn't one of our own watchdogs. If this keeps showing up at
        // the same elapsed time across requests, suspect the infra layer,
        // not CONNECT_TIMEOUT_MS / NO_DATA_TIMEOUT_MS above.
        console.warn(`[proxy] stream connection closed early agent=${agentName} elapsed=${elapsedS()}s chunks=${chunkCount} bytes=${bytesForwarded}`);
      }
    });

    try {
      resetNoDataTimer(); // start no-data watchdog
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        resetNoDataTimer(); // reset watchdog on each chunk
        chunkCount++;
        bytesForwarded += value.byteLength;
        res.write(value);
      }
      endedNormally = true;
      console.log(`[proxy] stream complete agent=${agentName} elapsed=${elapsedS()}s chunks=${chunkCount} bytes=${bytesForwarded}`);
    } catch (streamErr) {
      // Write a JSON-RPC error event BEFORE res.end() (the finally below) so the
      // client can surface the real error instead of showing a blank "Task completed".
      const msg = streamErr instanceof Error ? streamErr.message : 'Stream error';
      console.error(`[proxy] stream error agent=${agentName} elapsed=${elapsedS()}s chunks=${chunkCount} bytes=${bytesForwarded}: ${msg}`);
      if (!res.writableEnded) {
        res.write(`data: ${JSON.stringify({ error: { code: -32099, message: msg } })}\n\n`);
      }
    } finally {
      clearInterval(heartbeat);
      if (noDataTimer) clearTimeout(noDataTimer);
      res.end();
    }
  } catch (err) {
    // Setup-phase errors (resolveAgent, fetch connect, etc.) — headers not yet sent
    if (res.destroyed) return; // client gone — nobody to answer
    console.error('[proxy] stream setup error:', err);
    if (!res.headersSent) {
      const reason = controller.signal.aborted ? controller.signal.reason as Error : undefined;
      const msg = reason?.message ?? (err instanceof Error ? err.message : 'Upstream error');
      res.status(502).json({ error: msg });
    }
  } finally {
    clearTimeout(connectTimer);
  }
});

// ---------------------------------------------------------------------------
// GET /api/proxy/card?agentName=<name>
// Fetches the agent card (/.well-known/agent.json) via the backend
// so the frontend doesn't need to know the agent URL.
// ---------------------------------------------------------------------------
router.get('/card', requireAuth, async (req: Request, res: Response): Promise<void> => {
  const { agentName } = req.query as { agentName?: string };
  if (!agentName) {
    res.status(400).json({ error: 'agentName required' });
    return;
  }

  try {
    const agent = await resolveAgent(agentName, req);
    if (!agent) {
      res.status(403).json({ error: 'Agent not found or access denied' });
      return;
    }

    const base = agent.url.replace(/\/+$/, '');
    const headers: Record<string, string> = {};
    if (agent.apiKey) headers['X-API-Key'] = agent.apiKey;

    // 404 means "agent is up but has no card" (the UI treats it as connected), so
    // it must not be returned while the agent is still starting: answer 503 and
    // let the startup overlay retry.
    let transient: string | null = null;
    for (const path of CARD_PATHS) {
      try {
        const r = await fetch(`${base}${path}`, { headers, signal: AbortSignal.timeout(CARD_TIMEOUT_MS) });
        if (r.ok) {
          const card = await r.json();
          res.json(card);
          return;
        }
        if (isTransientStatus(r.status)) transient = `status=${r.status}`;
      } catch (err) {
        transient = err instanceof Error ? err.message : 'network error';
      }
    }
    if (transient) {
      console.warn(`[proxy] card not ready agent=${agentName} (${transient})`);
      res.status(503).json({ error: 'Agent not ready' });
      return;
    }
    res.status(404).json({ error: 'Agent card not found' });
  } catch (err) {
    console.error('[proxy] card error:', err);
    res.status(502).json({ error: err instanceof Error ? err.message : 'Upstream error' });
  }
});

export default router;

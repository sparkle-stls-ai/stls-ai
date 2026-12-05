# sofia-admin — run everything in one command

`dev-all.sh` / `stop-all.sh` start and stop all eight sofia-admin
processes together, each reading its own `.env` (or `.env.<name>` —
see the table below). Mirrors the same pattern already used by
`samples/client/sofia-client-secure` and `samples/client/sofia-client`.

## What it starts

| # | Process | Directory | Env file | Port |
|---|---|---|---|---|
| 1 | `identity_trust_registry` | `server/identity_trust_registry/` | `.env.trust_registry` | `8100` |
| 2 | `identity_bridge` | `server/identity_bridge/` | `.env.identity_bridge` | `8000` |
| 3 | `monitoring` | `server/monitoring/` | `.env` | `8011` |
| 4 | `keys_management` | `server/keys_management/` | `.env` | `8012` |
| 5 | `redis` (`sofia_redis_agent`) | `server/redis/` | `.env` | `8013` |
| 6 | `identity_manager` | `server/identity_manager/` | `.env` | `8014` |
| 7 | `grantor_agent` | `server/grantor_agent/` | `.env` | `8015` |
| 8 | `coordinator` (`sofia_admin_agent`) | `server/coordinator/` | `.env` | `8010` |

`operator-b/` is **not** included — it's a separate, second-operator
deployment of `grantor_agent`/`identity_manager`/`identity_bridge`
(its own ports, its own Redis DB `/1`), meant to be started
independently when testing the inter-operator scenario. See the main
[`../README.md`](../README.md) for that.

## Order, and why

1. **`identity_trust_registry`, `identity_bridge`** — standalone,
   read-only processes. `identity_bridge` publishes the status list
   `identity_manager`'s own revocation checks fetch, so it's started
   before the sub-agents that might need it.
2. **`monitoring`, `keys_management`, `redis`, `identity_manager`** —
   the coordinator's four secure sub-agents.
3. **`grantor_agent`** — shares `identity_manager`'s keystore and
   credential cache (same Redis), loaded at its own startup.
4. **`coordinator`** — resolves every sub-agent's `BASE_URL_*` from
   its own `.env`; started last.

In practice nothing here hard-blocks on startup order — A2A agent
cards and the bridge's status list are fetched lazily, on the first
real call, not at process start — but this order keeps the log output
readable and matches the main README's own documented sequence.

## Prerequisites

Unchanged from the main `README.md`:

- **Postgres** reachable (the "sofia" database, migrations already
  applied) — shared by every process above except `identity_bridge`
  and `identity_trust_registry`, which also need it.
- **Redis** reachable — the actual datastore (task store, STLS
  session cache, API-key cache, identity keystore/credential
  cache/status-list bitstring). Not the same thing as the `redis`
  process in the table above (`sofia_redis_agent`), which is an A2A
  agent that *talks about* Redis, not Redis itself. Neither Postgres
  nor Redis is started by this script.
- Python deps installed in the active virtualenv (`pip install` per
  each service's own README/imports).
- Each service's own `.env` already configured — copy from its
  `env.example` / `env.identity_bridge.example` /
  `env.trust_registry.example` if missing, and see the main README's
  "Running locally" / "Identity-compliant sub-agents" sections for
  what each one needs (API keys issued via `sofia_api_keys_agent`,
  matching `IDENTITY_*` vars across processes, etc.).

This script does **not** bootstrap any identity, issue any API key,
or run any of the one-off setup scripts (`bootstrap_coordinator_identity.py`,
`bootstrap_grantor_agent_identity.py`, …) — it only starts the eight
long-running processes.

## Usage

```bash
# Foreground — Ctrl+C stops all eight together
bash scripts/dev-all.sh

# Background
bash scripts/dev-all.sh &
# ... later, from the same directory:
bash scripts/stop-all.sh
```

`stop-all.sh` reads the PID `dev-all.sh` recorded in `.dev-all.pid`
(repo-relative to `sofia-admin/`, gitignored) and signals that whole
process group — the same mechanism `dev-all.sh`'s own `Ctrl+C` trap
uses, just triggered from the outside.

If `.dev-all.pid` is missing or stale (process already gone),
`stop-all.sh` says so and exits cleanly — it's safe to run even if
nothing is up.

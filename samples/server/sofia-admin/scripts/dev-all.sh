#!/usr/bin/env bash
# Starts every sofia-admin process in one shell, each from its own
# directory so it loads its own .env (or .env.<name> for the two
# processes that use a non-default filename — see README.md next to
# this script).
#
# Order matters a little, even though every process here tolerates a
# peer not being up yet (A2A agent cards and the identity bridge's
# status list are fetched lazily, on first real call, not at startup):
#   1. identity_trust_registry, identity_bridge — standalone, read
#      from Postgres/Redis that identity_manager already writes to;
#      identity_bridge's status list is what identity_manager's own
#      revocation checks fetch.
#   2. monitoring, keys_management, redis (sofia_redis_agent),
#      identity_manager — the coordinator's four secure sub-agents.
#   3. grantor_agent — shares identity_manager's keystore/credential
#      cache (same Redis), loads its own identity from there at
#      startup.
#   4. coordinator — resolves every sub-agent's BASE_URL_* from its
#      own .env; started last so its own first log lines come after
#      everything it depends on.
#
# Prerequisites unchanged from README.md: Postgres and the actual
# Redis server (the datastore — NOT the sofia_redis_agent sub-agent
# started below) already running and reachable, Python deps
# installed in the active virtualenv, and each service's own .env
# already configured (copy from its env*.example if missing).
#
# Running in the foreground: Ctrl+C stops all eight together —
# `kill 0` signals the whole process group this script and its
# background jobs belong to.
# Running in the background (`bash scripts/dev-all.sh &`, or started
# from a tool with no terminal to Ctrl+C in): use `scripts/stop-all.sh`
# — this script records its own PID in .dev-all.pid for it to find.
#
# Usage:
#   bash scripts/dev-all.sh
#   bash scripts/stop-all.sh

set -eu
cd "$(dirname "$0")/.."

echo $$ > .dev-all.pid
trap 'rm -f .dev-all.pid; kill 0' EXIT INT TERM

echo "[dev-all] identity_trust_registry -> http://localhost:8100"
(cd server/identity_trust_registry && python3 run_trust_registry.py) &

echo "[dev-all] identity_bridge         -> http://localhost:8000"
(cd server/identity_bridge && python3 run_identity_bridge.py) &

echo "[dev-all] monitoring              -> http://localhost:8011"
(cd server/monitoring && python3 server.py) &

echo "[dev-all] keys_management         -> http://localhost:8012"
(cd server/keys_management && python3 server.py) &

echo "[dev-all] redis (sofia_redis_agent) -> http://localhost:8013"
(cd server/redis && python3 server.py) &

echo "[dev-all] identity_manager        -> http://localhost:8014"
(cd server/identity_manager && python3 server.py) &

echo "[dev-all] grantor_agent           -> http://localhost:8015"
(cd server/grantor_agent && python3 server.py) &

echo "[dev-all] coordinator             -> http://localhost:8010"
(cd server/coordinator && python3 server.py) &

wait

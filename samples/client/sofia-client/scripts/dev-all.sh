#!/usr/bin/env bash
# Starts both dev-mode processes this project needs (README.md step 5)
# in one shell: the Express backend and the React dev server.
#
# Running in the foreground: Ctrl+C stops both together — `kill 0`
# signals the whole process group this script and its background jobs
# belong to.
# Running in the background (`npm run dev:all &`, or started from a
# tool with no terminal to Ctrl+C in): use `scripts/stop-all.sh` —
# this script records its own PID in .dev-all.pid for it to find.
#
# Prerequisites unchanged from the README: `npm install` run, `.env`
# configured.
#
# Ports (3001/5174) are different from sofia-client-secure's (3000/5173)
# on purpose, so both apps can run at the same time in dev.
#
# Usage:
#   bash scripts/dev-all.sh      # or: npm run dev:all
#   bash scripts/stop-all.sh     # or: npm run stop:all

set -eu
cd "$(dirname "$0")/.."

echo $$ > .dev-all.pid
trap 'rm -f .dev-all.pid; kill 0' EXIT INT TERM

echo "[dev-all] Express backend  -> http://localhost:3001"
npm run dev:server &

echo "[dev-all] React dev server -> http://localhost:5174"
npm run dev &

wait

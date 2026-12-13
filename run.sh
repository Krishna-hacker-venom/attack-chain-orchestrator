#!/usr/bin/env bash
# Attack Chain Orchestrator — one-command startup.
# Binds the API to 127.0.0.1 (NOT exposed to the internet). Idempotent.
#
#   ./run.sh            # start everything
#
set -uo pipefail
cd "$(dirname "$0")"

GREEN='\033[0;32m'; YEL='\033[0;33m'; RED='\033[0;31m'; NC='\033[0m'
say(){ echo -e "${GREEN}[run]${NC} $*"; }
warn(){ echo -e "${YEL}[run]${NC} $*"; }
err(){ echo -e "${RED}[run]${NC} $*"; }

# 0) .env present?
if [ ! -f .env ]; then
  err ".env missing. Copy the template and fill it in:  cp .env.example .env && nano .env"
  exit 1
fi

# 1) venv
if [ ! -d .venv ]; then err ".venv missing — create it and pip install -r requirements.txt"; exit 1; fi
# shellcheck disable=SC1091
source .venv/bin/activate

# 2) Postgres reachable?
if command -v pg_isready >/dev/null && ! pg_isready -h localhost -p 5432 >/dev/null 2>&1; then
  warn "Postgres not reachable on localhost:5432 — start it (sudo systemctl start postgresql)."
fi

# 3) ZAP (only needed for active ZAP scans; fine to skip in SAFE_MODE)
if ! curl -s -m3 http://localhost:8090/JSON/core/view/version/ >/dev/null 2>&1; then
  if [ -x "$HOME/ZAP_2.16.1/zap.sh" ]; then
    say "Starting ZAP daemon (background)…"
    setsid "$HOME/ZAP_2.16.1/zap.sh" -daemon -host 0.0.0.0 -port 8090 \
      -config api.disablekey=true > "$HOME/zap.log" 2>&1 < /dev/null &
    disown
  else
    warn "ZAP not found/running — passive recon works without it; active ZAP scans won't."
  fi
fi

# 4) (Re)start the API on localhost
pkill -f 'uvicorn main:app' >/dev/null 2>&1
sleep 2
say "Starting API on http://127.0.0.1:8000 …"
setsid uvicorn main:app --host 127.0.0.1 --port 8000 > "$HOME/server.log" 2>&1 < /dev/null &
disown
sleep 5

# 5) Health + the knobs that matter
if curl -s -m5 http://localhost:8000/health >/dev/null 2>&1; then
  say "API is up. Current profile:"
  curl -s http://localhost:8000/health | python3 -m json.tool
  echo
  say "API docs:  http://127.0.0.1:8000/docs"
  say "Run a passive engagement:  ./engage.sh https://your-authorized-target"
else
  err "API did not come up — check ~/server.log"; tail -n 20 "$HOME/server.log"; exit 1
fi

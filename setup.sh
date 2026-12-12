#!/usr/bin/env bash
# ============================================================================
# One-time setup for a fresh clone.
#   ./setup.sh
# Creates .env from the template, AUTO-GENERATES a SECRET_KEY, and installs the
# Python deps. After this the ONLY thing you add by hand is your LLM API key.
# Idempotent: safe to re-run (won't overwrite an existing .env or secret).
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")"

GREEN='\033[0;32m'; YEL='\033[0;33m'; NC='\033[0m'
say(){ echo -e "${GREEN}[setup]${NC} $*"; }
warn(){ echo -e "${YEL}[setup]${NC} $*"; }

# 1) .env from template (never clobber an existing one)
if [ -f .env ]; then
  say ".env already exists — keeping it (delete it first to regenerate)."
else
  cp .env.example .env
  say "created .env from .env.example"
fi

# 2) SECRET_KEY — generate once if it is blank or still the placeholder.
cur="$(grep -E '^SECRET_KEY=' .env | head -1 | cut -d= -f2- || true)"
if [ -z "$cur" ] || [ "$cur" = "change-me-to-a-long-random-string" ]; then
  python3 - <<'PY'
import re, secrets, pathlib
key = secrets.token_urlsafe(48)
p = pathlib.Path(".env"); t = p.read_text()
t = re.sub(r'(?m)^SECRET_KEY=.*$', f'SECRET_KEY={key}', t) if re.search(r'(?m)^SECRET_KEY=', t) \
    else t.rstrip("\n") + f"\nSECRET_KEY={key}\n"
p.write_text(t)
PY
  say "generated a fresh SECRET_KEY"
else
  say "SECRET_KEY already set — kept"
fi

# 3) Python venv + dependencies
if [ ! -d .venv ]; then
  python3 -m venv .venv
  say "created .venv"
fi
./.venv/bin/pip install -q --upgrade pip >/dev/null 2>&1 || true
./.venv/bin/pip install -q -r requirements.txt
say "installed Python requirements"

# 4) What the user must still do
echo
say "DONE. The only thing left is your LLM API key — edit .env and set ONE of:"
echo "        LLM_API_KEY=sk-...        (+ LLM_BASE_URL / LLM_MODEL for non-Groq)"
echo "        GROQ_API_KEY=gsk_...      (Groq default)"
echo
say "Then set your target + mode in .env (ENGAGEMENT_SCOPE / ENGAGEMENT_TARGET / SCAN_MODE)"
say "and start it:   ./run.sh"
echo
warn "Optional SAST tools are NOT installed here (semgrep's deps conflict with the app)."
warn "Install them isolated only if you want /scan/sast:"
echo "        python -m venv ~/.sast-venv && ~/.sast-venv/bin/pip install semgrep"
echo "        export SEMGREP_BIN=~/.sast-venv/bin/semgrep    # codeql: set CODEQL_BIN"

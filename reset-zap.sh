#!/usr/bin/env bash
# ============================================================================
# reset-zap.sh — stop ZAP, drop its (oversized/corrupt) session, restart fresh.
#
# WHY: ZAP's embedded HSQLDB session file (~/.ZAP/session/*.data) accumulates ALL
# scanned traffic. After a long-running daemon it can balloon to many GB and
# corrupt — zap.log then shows "IO error: RowInputBinary ... EOFException" and ZAP
# can no longer PERSIST new messages. Symptom downstream: a freshly spidered target
# never lands in the Sites tree, so the active scan 400s with URL_NOT_FOUND and the
# whole scan is marked failed. Clearing the session fixes it.
#
#   ./reset-zap.sh          # stop ZAP, delete session, restart via ./run.sh
#   ./reset-zap.sh --no-start   # stop + clean only (don't restart)
#
# This script NEVER scans anything. It only manages the local ZAP daemon + session.
# ============================================================================
set -uo pipefail
cd "$(dirname "$0")"

G='\033[0;32m'; Y='\033[0;33m'; R='\033[0;31m'; NC='\033[0m'
say(){ echo -e "${G}[reset-zap]${NC} $*"; }
warn(){ echo -e "${Y}[reset-zap]${NC} $*"; }
err(){ echo -e "${R}[reset-zap]${NC} $*" >&2; }

SESSION_DIR="$HOME/.ZAP/session"

# 1) Show what we're about to reclaim.
if [ -d "$SESSION_DIR" ]; then
  say "Current ZAP session dir: $SESSION_DIR"
  du -sh "$SESSION_DIR" 2>/dev/null | sed 's/^/    /'
  ls -lhS "$SESSION_DIR" 2>/dev/null | awk 'NR>1{print "    "$5"\t"$9}' | head -6
else
  warn "No session dir at $SESSION_DIR (nothing to clean)."
fi

# 2) Stop the running ZAP daemon (match the 2.16.1 jar the project launches).
if pgrep -f 'zap-2\.16\.1\.jar' >/dev/null 2>&1; then
  say "Stopping ZAP daemon…"
  pkill -f 'zap-2\.16\.1\.jar'
  for _ in $(seq 1 15); do pgrep -f 'zap-2\.16\.1\.jar' >/dev/null 2>&1 || break; sleep 1; done
  if pgrep -f 'zap-2\.16\.1\.jar' >/dev/null 2>&1; then
    warn "ZAP still up after SIGTERM — sending SIGKILL."; pkill -9 -f 'zap-2\.16\.1\.jar'; sleep 2
  fi
  say "ZAP stopped."
else
  warn "No running ZAP daemon found."
fi

# 3) Remove the session files (throwaway scan state; re-created fresh on next start).
if [ -d "$SESSION_DIR" ]; then
  say "Deleting old session files under $SESSION_DIR …"
  # Scoped to the session dir only; these are ZAP's own cache, safe to drop.
  rm -rf "${SESSION_DIR:?}/"untitled*.* "${SESSION_DIR:?}/"untitled*.tmp 2>/dev/null || true
  say "Reclaimed. Session dir now:"; du -sh "$SESSION_DIR" 2>/dev/null | sed 's/^/    /'
fi

# 4) Restart (via run.sh, which only (re)starts ZAP if it's down) unless --no-start.
if [ "${1:-}" = "--no-start" ]; then
  say "Done (--no-start): ZAP is stopped and cleaned. Start it later with ./run.sh"
  exit 0
fi
say "Restarting ZAP + API via ./run.sh …"
exec ./run.sh

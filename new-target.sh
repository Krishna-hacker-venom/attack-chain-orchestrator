#!/usr/bin/env bash
# ============================================================================
# new-target.sh — configure a NEW engagement target in ONE place.
#
# Collects your target info (name, scope, target URL, rate cap, headers, mode)
# and writes it into .env — the single source of truth. engagement.py then
# propagates it to EVERY scanner automatically (rate cap, identification/auth
# headers, scope guard), so you set a target once, not per tool.
#
# Secrets already in .env (LLM_API_KEY / GROQ_API_KEY / SECRET_KEY / DB_URL) are
# NEVER touched. The previous .env is backed up to .env.bak.
#
#   ./new-target.sh                 # interactive — current values shown as defaults
#   ./new-target.sh --from FILE     # non-interactive: apply KEY=VALUE lines from FILE
#                                   #   (e.g. a filled copy of new-target.env.template)
#   ./new-target.sh --show          # print the active engagement profile and exit
#   ./new-target.sh --help
#
# Override the file it writes with  ACO_ENV_FILE=/path/to/.env  (default: ./.env).
#
# ONLY configure targets you are AUTHORIZED to test. Leaving ENGAGEMENT_SCOPE blank
# = UNRESTRICTED (every target allowed) — use only when nothing is out of scope.
# This script does NOT run any scan; start the API yourself afterwards (./run.sh).
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")"
ENV="${ACO_ENV_FILE:-.env}"

G='\033[0;32m'; Y='\033[0;33m'; C='\033[0;36m'; R='\033[0;31m'; B='\033[1m'; NC='\033[0m'
say(){ echo -e "${G}[new-target]${NC} $*"; }
warn(){ echo -e "${Y}[new-target]${NC} $*"; }
err(){ echo -e "${R}[new-target]${NC} $*" >&2; }

# Engagement keys this script manages (whitelist — nothing else is written).
KEYS=(ENGAGEMENT_NAME ENGAGEMENT_SCOPE ENGAGEMENT_TARGET ENGAGEMENT_RPS \
      ENGAGEMENT_HEADER ENGAGEMENT_AUTH SCAN_MODE SAFE_MODE MSF_AUTO_EXPLOIT SAST_ALLOWED_ROOTS)

cur(){ grep -E "^$1=" "$ENV" 2>/dev/null | head -1 | cut -d= -f2- | sed 's/^[[:space:]]*//' || true; }

show_profile(){
  echo -e "${B}Active engagement profile${NC} (from $ENV):"
  for k in "${KEYS[@]}"; do
    local v; v="$(cur "$k")"
    if [ "$k" = "ENGAGEMENT_AUTH" ]; then
      [ -n "$v" ] && v="(set — hidden)" || v="(none)"
    fi
    [ "$k" = "ENGAGEMENT_SCOPE" ] && [ -z "$v" ] && v="* (UNRESTRICTED — all targets allowed)"
    printf "  %-20s %s\n" "$k" "${v:-"(blank)"}"
  done
}

# apply_pairs KEY=VALUE ...  — upsert each key into $ENV (backup first).
apply_pairs(){
  [ -f "$ENV" ] && cp "$ENV" "$ENV.bak"
  local tmp; tmp="$(mktemp)"
  printf '%s\n' "$@" > "$tmp"
  # NOTE: the program comes from the heredoc (python's stdin); the pairs come from the
  # file in argv[2]. Piping pairs into `python3 - <<PY` would NOT work — the heredoc
  # overrides the pipe as stdin.
  python3 - "$ENV" "$tmp" <<'PY'
import re, sys, pathlib
env = pathlib.Path(sys.argv[1])
pairs = pathlib.Path(sys.argv[2]).read_text().splitlines()
text = env.read_text() if env.exists() else ""
n = 0
for line in pairs:
    if not line or "=" not in line:
        continue
    k, v = line.split("=", 1)
    pat = re.compile(r'(?m)^' + re.escape(k) + r'=.*$')
    repl = k + "=" + v
    if pat.search(text):
        text = pat.sub(lambda m, r=repl: r, text)
    else:
        text = (text.rstrip("\n") + "\n" + repl + "\n") if text else (repl + "\n")
    n += 1
env.write_text(text)
print("  applied %d key(s)" % n)
PY
  rm -f "$tmp"
}

host_of(){ printf '%s' "$1" | sed -E 's#^[a-z]+://##; s#/.*##; s#:.*##'; }

# ---- modes -----------------------------------------------------------------
case "${1:-}" in
  --help|-h) sed -n '2,27p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
  --show)    [ -f "$ENV" ] || { err "$ENV not found — run ./setup.sh first."; exit 1; }
             show_profile; exit 0 ;;
esac

[ -f "$ENV" ] || { err "$ENV not found — run ./setup.sh first (creates .env + SECRET_KEY)."; exit 1; }

# ---- non-interactive: --from FILE -----------------------------------------
if [ "${1:-}" = "--from" ]; then
  FILE="${2:-}"
  [ -n "$FILE" ] && [ -f "$FILE" ] || { err "usage: ./new-target.sh --from <file>"; exit 1; }
  declare -a pairs=()
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line#"${line%%[![:space:]]*}"}"                 # ltrim
    [ -z "$line" ] && continue
    [ "${line:0:1}" = "#" ] && continue
    key="${line%%=*}"; val="${line#*=}"
    key="$(printf '%s' "$key" | tr -d '[:space:]')"
    # only managed keys; skip untouched placeholders like <PUT_...>
    case " ${KEYS[*]} " in *" $key "*) ;; *) continue ;; esac
    case "$val" in '<'*'>') continue ;; esac
    val="${val#"${val%%[![:space:]]*}"}"                    # ltrim value
    pairs+=("$key=$val")
  done < "$FILE"
  [ ${#pairs[@]} -gt 0 ] || { err "no managed ENGAGEMENT_*/SCAN_MODE keys found in $FILE"; exit 1; }
  say "applying ${#pairs[@]} key(s) from $FILE …"
  apply_pairs "${pairs[@]}"
  say "done. backup: $ENV.bak"
  echo; show_profile
  echo; warn "Restart the API to load it:  ./run.sh   (or ./full_run.sh <target>)"
  exit 0
fi

# ---- interactive -----------------------------------------------------------
echo -e "${B}${C}Configure a new engagement target${NC}"
echo    "Press Enter to keep the current value shown in [brackets]. Ctrl-C to abort."
echo    "Only configure targets you are authorized to test."
echo

ask(){ local p="$1" d="${2:-}" a; if [ -n "$d" ]; then read -rp "$p [$d]: " a || true; else read -rp "$p: " a || true; fi; printf '%s' "${a:-$d}"; }

NAME="$(ask "1) Engagement / target name (label only)" "$(cur ENGAGEMENT_NAME)")"

echo
echo "2) In-scope host(s)/CIDR(s), comma-separated — list EACH host, no wildcards."
echo "   Leave BLANK = UNRESTRICTED (every target allowed; use only if nothing is out of scope)."
SCOPE="$(ask "   ENGAGEMENT_SCOPE" "$(cur ENGAGEMENT_SCOPE)")"
[ -z "$SCOPE" ] && warn "   scope blank -> UNRESTRICTED mode."

echo
echo "3) Primary target URL (scheme + host[:port][/path]). Blank = derived from first scope host."
DEF_TARGET="$(cur ENGAGEMENT_TARGET)"
[ -z "$DEF_TARGET" ] && [ -n "$SCOPE" ] && DEF_TARGET="https://$(host_of "${SCOPE%%,*}")"
TARGET="$(ask "   ENGAGEMENT_TARGET" "$DEF_TARGET")"
if [ -n "$SCOPE" ] && [ -n "$TARGET" ]; then
  th="$(host_of "$TARGET")"
  case ",$SCOPE," in *",$th,"*|*"$th"*) ;; *) warn "   heads-up: target host '$th' is not listed in the scope — scans to it will 403." ;; esac
fi

echo
RPS="$(ask "4) Rate cap in requests/sec (0 = no cap; keep <= program limit)" "$(cur ENGAGEMENT_RPS)")"
RPS="${RPS:-0}"

echo
echo "5) Identification header the program requires (e.g. 'X-HackerOne: handle'). Blank = none."
HEADER="$(ask "   ENGAGEMENT_HEADER" "$(cur ENGAGEMENT_HEADER)")"

echo
echo "6) Authenticated-session header, attached to EVERY scan request (secret; not echoed)."
echo "   Format 'Name: value', e.g. 'Cookie: session=...'  |  'Authorization: Bearer ...'"
CUR_AUTH="$(cur ENGAGEMENT_AUTH)"
if [ -n "$CUR_AUTH" ]; then echo "   current: (set — hidden). Enter to keep, type 'none' to clear, or paste a new one."; fi
read -rsp "   ENGAGEMENT_AUTH: " AUTH_IN || true; echo
if [ -z "$AUTH_IN" ]; then AUTH="$CUR_AUTH"; AUTH_SET=keep
elif [ "$AUTH_IN" = "none" ]; then AUTH=""; AUTH_SET=clear
else AUTH="$AUTH_IN"; AUTH_SET=new; fi

echo
echo "7) Scan mode — MATCH YOUR WRITTEN AUTHORIZATION:"
echo "     safe    = passive recon + detection + reporting only (active blocked)"
echo "     waf     = passive + WAF-testing endpoints"
echo "     active  = full engagement (all active scanners; Metasploit check-only)"
echo "     exploit = active + WEAPONIZED Metasploit auto-exploitation"
MODE="$(ask "   SCAN_MODE (safe/waf/active/exploit)" "$(cur SCAN_MODE)")"
MODE="${MODE:-safe}"
MSF_ARM="$(cur MSF_AUTO_EXPLOIT)"; MSF_ARM="${MSF_ARM:-false}"
if [ "$MODE" = "active" ] || [ "$MODE" = "exploit" ]; then
  warn "   '$MODE' runs intrusive tools. This needs explicit written authorization."
  CONFIRM="$(ask "   Enable active scanning now (set SAFE_MODE=false)? (y/N)" "N")"
  case "$CONFIRM" in y|Y|yes|YES) SAFE=false ;; *) SAFE=true; warn "   keeping SAFE_MODE=true -> active scanners stay blocked until you flip it." ;; esac
  if [ "$MODE" = "exploit" ]; then
    warn "   'exploit' can FIRE real exploits — a fired exploit can CRASH the target service."
    CONFIRM2="$(ask "   Arm weaponized auto-exploitation now (set MSF_AUTO_EXPLOIT=true)? (y/N)" "N")"
    case "$CONFIRM2" in y|Y|yes|YES) MSF_ARM=true ;; *) MSF_ARM=false; warn "   keeping MSF_AUTO_EXPLOIT=false -> Metasploit stays check-only until you flip it." ;; esac
  fi
else
  SAFE=true
fi

echo
SAST="$(ask "8) SAST local source roots (local code only; blank = this project)" "$(cur SAST_ALLOWED_ROOTS)")"

# ---- build + apply ---------------------------------------------------------
echo
declare -a pairs=(
  "ENGAGEMENT_NAME=$NAME"
  "ENGAGEMENT_SCOPE=$SCOPE"
  "ENGAGEMENT_TARGET=$TARGET"
  "ENGAGEMENT_RPS=$RPS"
  "ENGAGEMENT_HEADER=$HEADER"
  "SCAN_MODE=$MODE"
  "SAFE_MODE=$SAFE"
  "MSF_AUTO_EXPLOIT=$MSF_ARM"
  "SAST_ALLOWED_ROOTS=$SAST"
)
[ "$AUTH_SET" != "keep" ] && pairs+=("ENGAGEMENT_AUTH=$AUTH")

say "writing to $ENV (backup -> $ENV.bak) …"
apply_pairs "${pairs[@]}"
echo
show_profile
echo
[ "$SAFE" = "false" ] && warn "ACTIVE scanning is ENABLED (SAFE_MODE=false). Only scan what you are permitted to."
[ "$MSF_ARM" = "true" ] && warn "WEAPONIZED AUTO-EXPLOITATION is ARMED (SCAN_MODE=exploit + MSF_AUTO_EXPLOIT=true). Metasploit will FIRE exploits at in-scope hosts — a fired exploit can crash a service. Only within authorized scope."
say "Restart the API to load the new target:"
echo "    ./run.sh                              # start/reload the API, then drive it"
echo "    ./full_run.sh ${TARGET:-<target>}     # full pipeline against this target"
echo "    curl -s http://127.0.0.1:8000/health  # confirm the active profile"

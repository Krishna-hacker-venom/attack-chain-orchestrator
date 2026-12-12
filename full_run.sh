#!/usr/bin/env bash
# ===========================================================================
# full_run.sh — run the WHOLE tool end-to-end against the configured target.
#
#   ./full_run.sh                         # target from .env (ENGAGEMENT_TARGET)
#   ./full_run.sh http://localhost:3000   # explicit target
#   ./full_run.sh http://localhost:3000 300   # + ZAP wait seconds (default 240)
#
# Phases:  (re)start API -> recon -> mapping -> active scan -> VALIDATE ->
#          grounded attack-chain -> report.  Tools that aren't installed are
#          skipped cleanly. Only touches the in-scope target (ENGAGEMENT_SCOPE).
# ===========================================================================
set -uo pipefail
cd "$(dirname "$0")"
B="http://127.0.0.1:8000"
GREEN='\033[0;32m'; YEL='\033[0;33m'; CYN='\033[0;36m'; RED='\033[0;31m'; NC='\033[0m'
hdr(){ echo -e "\n${CYN}========== $* ==========${NC}"; }
ok(){ echo -e "  ${GREEN}✓${NC} $*"; }
skip(){ echo -e "  ${YEL}•${NC} $*"; }
bad(){ echo -e "  ${RED}✗${NC} $*"; }

ZAP_WAIT="${2:-240}"

# --- 1) (re)start the API with the current code ---------------------------
hdr "1. START API (fresh code)"
./run.sh >/tmp/full_run_runsh.log 2>&1
if ! curl -s -m5 "$B/health" >/dev/null; then bad "API didn't start — see /tmp/full_run_runsh.log"; exit 1; fi
TARGET="${1:-$(curl -s "$B/health" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("engagement",{}).get("default_target",""))' 2>/dev/null)}"
TARGET="${TARGET:-http://localhost:3000}"
PROFILE=$(curl -s "$B/health" | python3 -c 'import sys,json
d=json.load(sys.stdin)
e=d.get("engagement",{})
print("scope=%s rps=%s mode=%s safe=%s" % (e.get("scope"), e.get("rps_cap"), d.get("scan_mode"), d.get("safe_mode")))' 2>/dev/null)
ok "API up · target: $TARGET"
ok "profile: $PROFILE"

# helper: POST and show HTTP status + a short note; never abort the run
post(){ # $1 label  $2 url
  local code; code=$(curl -s -m "${3:-120}" -o /tmp/fr_out.json -w '%{http_code}' -X POST "$2")
  if [ "$code" = "200" ]; then ok "$1 (HTTP $code)"; else
    if grep -qiE "not installed|not found|No such file" /tmp/fr_out.json 2>/dev/null; then skip "$1 — tool not installed"; else bad "$1 (HTTP $code) $(head -c 160 /tmp/fr_out.json)"; fi
  fi
}

# --- 2) Recon -------------------------------------------------------------
hdr "2. RECON  (fingerprint · ports · asset map)"
# Derive the host + sensible ports from $TARGET (NOT a hardcoded localhost) so recon
# stays inside the configured scope for any target, local lab or remote.
THOST=$(printf '%s' "$TARGET" | sed -E 's#^[a-z]+://##; s#/.*##; s#:.*##')
case "$THOST" in
  localhost|127.0.0.1) NPORTS="3000,8080,8090" ;;   # local lab (Juice Shop / ZAP)
  *)                   NPORTS="80,443,8080,8443" ;;  # typical web target
esac
post "whatweb fingerprint" "$B/scan/whatweb?target=$TARGET" 60
post "nmap port scan"      "$B/scan/nmap?target=$THOST&ports=$NPORTS" 120
post "attack-surface map"  "$B/attack-surfaces?target=$TARGET&ports=$NPORTS" 120

# --- 3) Active web scan ---------------------------------------------------
hdr "3. ACTIVE SCAN  (ZAP full · sqlmap detection)"
ZID=$(curl -s -m20 -X POST "$B/scan/zap/full?target=$TARGET" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("scan_id",""))' 2>/dev/null)
if [ -n "$ZID" ]; then
  ok "ZAP scan started ($ZID) — polling up to ${ZAP_WAIT}s"
  for i in $(seq 1 "$ZAP_WAIT"); do
    st=$(curl -s "$B/scan/zap/$ZID" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("status",""))' 2>/dev/null)
    [ "$st" = "completed" ] && { ok "ZAP completed"; break; }
    [ "$st" = "failed" ] && { bad "ZAP failed"; break; }
    sleep 1
    [ "$i" = "$ZAP_WAIT" ] && skip "ZAP still running — continuing (findings will keep filling)"
  done
else bad "ZAP did not start (daemon up on :8090?)"; fi
# sqlmap on a known Juice Shop parameterized endpoint (detection only)
case "$TARGET" in
  *localhost:3000*|*127.0.0.1:3000*) SQLU="$TARGET/rest/products/search?q=test" ;;
  *) SQLU="" ;;
esac
[ -n "$SQLU" ] && post "sqlmap detection" "$B/scan/sqlmap?target=$(python3 -c "import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1],safe=''))" "$SQLU")" 180 || skip "sqlmap — no known injectable URL for this target"

# tools not installed here
skip "nuclei / nikto / katana / xsstrike / testssl / wafw00f — not installed (skipped)"

# --- 4) Validate (false-positive killer) ----------------------------------
hdr "4. VALIDATE  (re-check hypotheses -> VALIDATED / REJECTED + evidence)"
curl -s -m300 -X POST "$B/findings/validate?target=$TARGET&limit=200" -o /tmp/fr_val.json -w '' 2>/dev/null
python3 - <<'PY' 2>/dev/null || skip "validate: no output"
import json
d=json.load(open("/tmp/fr_val.json"))
print(f"  checked {d.get('checked')} -> VALIDATED {d.get('VALIDATED')} · REJECTED {d.get('REJECTED')} · UNVERIFIED {d.get('UNVERIFIED')}")
for r in d.get("results",[]):
    if r.get("verdict")=="VALIDATED": print(f"    ✓ [{r['id']}] {r['alert_name'][:48]} — {r.get('confidence')}")
PY

# --- 4.5) Correlation -----------------------------------------------------
hdr "4.5 CORRELATE  (relate findings -> vuln hypotheses with real CVE examples)"
curl -s -m150 -X POST "$B/correlate?target=$TARGET" -o /tmp/fr_corr.json 2>/dev/null
python3 - <<'PY' 2>/dev/null || skip "correlate: no output"
import json
d=json.load(open("/tmp/fr_corr.json"))
print(f"  components {len(d.get('components',[]))} (with CVEs {d.get('cve_components')}) · hypotheses {len(d.get('hypotheses',[]))}")
for h in d.get("hypotheses",[])[:6]:
    print(f"    [{h['severity']}] {h['owasp'][:26]} — {h['title'][:52]} (CVEs {len(h.get('cves',[]))} · rel {len(h.get('related_finding_ids',[]))})")
if d.get("narrative"): print("  narrative:", d["narrative"][:200])
PY

# --- 5) Grounded attack chain ---------------------------------------------
hdr "5. ATTACK CHAIN  (AI plans only from VALIDATED, evidence-backed findings)"
code=$(curl -s -m120 -o /tmp/fr_chain.json -w '%{http_code}' -X POST "$B/chains/generate?target=$TARGET&grounded=true")
if [ "$code" = "409" ]; then
  skip "no VALIDATED findings yet — planning from raw hypotheses (grounded=false)"
  curl -s -m120 -o /tmp/fr_chain.json -X POST "$B/chains/generate?target=$TARGET&grounded=false"
fi
python3 - <<'PY' 2>/dev/null || skip "chain: none"
import json
d=json.load(open("/tmp/fr_chain.json"))
c=d.get("chain",{}) or {}
print(f"  chain {d.get('chain_id','?')[:8]} · grounded={d.get('grounded')} · used {d.get('findings_used')}/{d.get('findings_available')} findings")
for s in (c.get("steps") or [])[:6]:
    print(f"    {s.get('step_number')}. [{s.get('tool')}] {str(s.get('action'))[:60]}")
PY

# --- 6) Report ------------------------------------------------------------
hdr "6. REPORT  (reproducible evidence + SARIF)"
curl -s -m60 "$B/report?target=$TARGET&format=markdown" -o report.md
curl -s -m60 "$B/report?target=$TARGET&format=sarif" -o report.sarif.json
python3 - <<PY 2>/dev/null
import json,urllib.request
d=json.load(urllib.request.urlopen("$B/report?target=$TARGET&format=json", timeout=60))
t=d["totals"]
print(f"  findings {t['findings']} · validated {t.get('validated',0)} · rejected {t.get('rejected',0)} · chains {t['chains']}")
print(f"  by severity: {t['by_severity']}")
PY
ok "wrote report.md  +  report.sarif.json"

hdr "DONE"
echo -e "  Dashboard : ${B}/ui/"
echo -e "  Report    : $(pwd)/report.md"
echo -e "  Findings  : curl -s '$B/candidate-findings?target=$TARGET'"

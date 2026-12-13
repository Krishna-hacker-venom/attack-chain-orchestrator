#!/usr/bin/env bash
# ===========================================================================
# full_run.sh — run the WHOLE tool end-to-end against the configured target.
#
#   ./full_run.sh                              # target from .env, full scan
#   ./full_run.sh https://app.target.com       # explicit target -> auto-scoped to this run
#   ./full_run.sh https://app.target.com passive   # passive (non-intrusive) scan
#   ./full_run.sh https://app.target.com active 600  # active scan, wait up to 600s for ZAP
#   (2nd/3rd args: a scan type [passive|active|full] and/or a ZAP wait in seconds, any order)
#
# Passing an explicit target SCOPES this run to it (via POST /engagement/configure),
# so full_run.sh works on ANY target you point it at. Typing the target is the
# authorization decision — ONLY run against hosts you are authorized to test. With no
# arg, the .env scope/target is used as-is.
#
# Phases:  (re)start API -> recon -> mapping -> active scan -> VALIDATE ->
#          grounded attack-chain -> report.  Tools that aren't installed are
#          skipped cleanly.
# ===========================================================================
set -uo pipefail
cd "$(dirname "$0")"
B="http://127.0.0.1:8000"
GREEN='\033[0;32m'; YEL='\033[0;33m'; CYN='\033[0;36m'; RED='\033[0;31m'; NC='\033[0m'
hdr(){ echo -e "\n${CYN}========== $* ==========${NC}"; }
ok(){ echo -e "  ${GREEN}✓${NC} $*"; }
skip(){ echo -e "  ${YEL}•${NC} $*"; }
bad(){ echo -e "  ${RED}✗${NC} $*"; }

# --- args: $1=target, then (in any order) a scan TYPE and/or a WAIT in seconds ---
#   scan type:  passive | active | full   (default full)
#     passive = recon + ZAP spider/passive scan only (non-intrusive); no active scan, no sqlmap
#     active  = recon + ZAP active scan + sqlmap (intrusive)
#     full    = everything (default)
#   wait: max seconds to wait for ZAP to COMPLETE (default 1800 = 30 min). A real active
#         scan takes many minutes — too small a wait = premature, PARTIAL report.
#   Also honoured as env vars: SCAN_TYPE=passive ZAP_WAIT=600 ./full_run.sh <target>
SCAN_TYPE="${SCAN_TYPE:-full}"
ZAP_WAIT="${ZAP_WAIT:-1800}"
for a in "${2:-}" "${3:-}"; do
  case "$a" in
    passive|active|full) SCAN_TYPE="$a" ;;
    ''|*[!0-9]*)         : ;;          # empty / non-numeric → ignore
    *)                   ZAP_WAIT="$a" ;;  # numeric → wait seconds
  esac
done
case "$SCAN_TYPE" in passive) ZAP_ACTIVE=false ;; *) ZAP_ACTIVE=true ;; esac

# --- 1) (re)start the API with the current code ---------------------------
hdr "1. START API (fresh code)"
./run.sh >/tmp/full_run_runsh.log 2>&1
if ! curl -s -m5 "$B/health" >/dev/null; then bad "API didn't start — see /tmp/full_run_runsh.log"; exit 1; fi
TARGET="${1:-$(curl -s "$B/health" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("engagement",{}).get("default_target",""))' 2>/dev/null)}"
TARGET="${TARGET:-http://localhost:3000}"
THOST=$(printf '%s' "$TARGET" | sed -E 's#^[a-z]+://##; s#/.*##; s#:.*##')

# If YOU passed an explicit target, scope THIS run to it — so `full_run.sh <target>`
# works on any target you point it at. Typing the target is the authorization decision
# (same operator-trust model as nmap/ZAP): only run against hosts you are AUTHORIZED to
# test. With no arg, the .env scope/target is used as-is.
if [ -n "${1:-}" ]; then
  if curl -s -m10 -X POST "$B/engagement/configure" -H 'Content-Type: application/json' \
       -d "{\"scope\":\"$THOST\",\"target\":\"$TARGET\"}" >/dev/null 2>&1; then
    ok "scoped this run to $THOST  (authorized targets only)"
  else
    skip "could not auto-scope $THOST — add it to ENGAGEMENT_SCOPE in .env, or POST /engagement/configure"
  fi
fi

PROFILE=$(curl -s "$B/health" | python3 -c 'import sys,json
d=json.load(sys.stdin)
e=d.get("engagement",{})
print("scope=%s rps=%s mode=%s safe=%s" % (e.get("scope"), e.get("rps_cap"), d.get("scan_mode"), d.get("safe_mode")))' 2>/dev/null)
ok "API up · target: $TARGET"
ok "profile: $PROFILE"
ok "scan type: $SCAN_TYPE  (ZAP active scan: $ZAP_ACTIVE · max wait: ${ZAP_WAIT}s)"

# helper: POST and show HTTP status + a short note; never abort the run
post(){ # $1 label  $2 url
  local code; code=$(curl -s -m "${3:-120}" -o /tmp/fr_out.json -w '%{http_code}' -X POST "$2")
  if [ "$code" = "200" ]; then ok "$1 (HTTP $code)"; else
    if grep -qiE "not installed|not found|No such file" /tmp/fr_out.json 2>/dev/null; then skip "$1 — tool not installed"; else bad "$1 (HTTP $code) $(head -c 160 /tmp/fr_out.json)"; fi
  fi
}

# --- 2) Recon -------------------------------------------------------------
hdr "2. RECON  (fingerprint · ports · asset map)"
# Pick sensible ports for the target host (THOST derived in step 1 from $TARGET, so
# recon scans the real target — never a hardcoded localhost).
case "$THOST" in
  localhost|127.0.0.1) NPORTS="3000,8080,8090" ;;   # local lab (Juice Shop / ZAP)
  *)                   NPORTS="80,443,8080,8443" ;;  # typical web target
esac
post "whatweb fingerprint" "$B/scan/whatweb?target=$TARGET" 60
post "nmap port scan"      "$B/scan/nmap?target=$THOST&ports=$NPORTS" 120
post "attack-surface map"  "$B/attack-surfaces?target=$TARGET&ports=$NPORTS" 120

# --- 3) Web scan (ZAP) ----------------------------------------------------
if [ "$SCAN_TYPE" = "passive" ]; then
  hdr "3. PASSIVE SCAN  (ZAP spider + passive analysis · no active/intrusive tests)"
else
  hdr "3. ACTIVE SCAN  (ZAP spider + active scan · sqlmap detection)"
fi
ZID=$(curl -s -m20 -X POST "$B/scan/zap/full?target=$TARGET&active=$ZAP_ACTIVE" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("scan_id",""))' 2>/dev/null)
if [ -n "$ZID" ]; then
  ok "ZAP scan started ($ZID) — waiting up to ${ZAP_WAIT}s for COMPLETION (live progress below)"
  last=""; zdone=""
  for ((t=0; t<ZAP_WAIT; t+=5)); do
    line=$(curl -s -m10 "$B/scan/zap/$ZID" | python3 -c 'import sys,json
d=json.load(sys.stdin)
lbl={"starting":"starting","spider":"spider (crawl)","active_scan":"active scan","analyzing":"analysing findings","completed":"completed","running":"running"}
ph=lbl.get(d.get("phase",""), d.get("phase",""))
pct=(int(d.get("percent",0) or 0)//5)*5
u=d.get("urls_found")
ux=(" · %s URLs found" % u) if u else ""
print("%s::%s %s%%%s" % (d.get("status",""), ph, pct, ux))' 2>/dev/null)
    st="${line%%::*}"; prog="${line#*::}"
    if [ -n "$prog" ] && [ "$prog" != "$last" ]; then echo -e "    ${CYN}⟳${NC} $prog"; last="$prog"; fi
    [ "$st" = "completed" ] && { ok "ZAP completed — full scan finished"; zdone=1; break; }
    [ "$st" = "failed" ]    && { bad "ZAP failed: $(curl -s "$B/scan/zap/$ZID" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("error",""))' 2>/dev/null)"; zdone=1; break; }
    sleep 5
  done
  if [ -z "$zdone" ]; then
    skip "ZAP did NOT finish within ${ZAP_WAIT}s — report will be PARTIAL / may be a false picture."
    skip "   Re-run with a longer wait, e.g.:  ./full_run.sh $TARGET $SCAN_TYPE $((ZAP_WAIT*2))"
  fi
else bad "ZAP did not start (daemon up on :8090? check /tmp/full_run_runsh.log)"; fi

# sqlmap (intrusive, detection-only) — active/full scan types only
if [ "$SCAN_TYPE" = "passive" ]; then
  skip "sqlmap — skipped (passive scan type)"
else
  case "$TARGET" in
    *localhost:3000*|*127.0.0.1:3000*) SQLU="$TARGET/rest/products/search?q=test" ;;
    *) SQLU="" ;;
  esac
  [ -n "$SQLU" ] && post "sqlmap detection" "$B/scan/sqlmap?target=$(python3 -c "import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1],safe=''))" "$SQLU")" 180 || skip "sqlmap — no known injectable URL for this target"
fi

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

# --- 6.5) Findings as a table (auto) --------------------------------------
hdr "FINDINGS  (candidate findings for this target, as a table)"
if [ -x ./findings-table.sh ]; then
  API_BASE="$B" ./findings-table.sh "$TARGET" || skip "findings table unavailable (API up on $B?)"
else
  skip "findings-table.sh not found — raw: curl -s '$B/candidate-findings?target=$TARGET'"
fi

hdr "DONE"
echo -e "  Report    : $(pwd)/report.md"
echo -e "  Findings  : ./findings-table.sh $TARGET      (add --md or --csv for other formats)"

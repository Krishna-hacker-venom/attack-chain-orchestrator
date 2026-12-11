#!/usr/bin/env bash
# Run a PASSIVE engagement against an authorized target, in order.
#
#   ./engage.sh https://app.example.com
#
# Prerequisites: ./run.sh is up, and .env ENGAGEMENT_SCOPE includes this target.
# Passive only: recon + WAF detect + surface map + chain plan + report. The active
# steps (sqlmap/xsstrike/nuclei/zap) are printed at the end for you to run
# deliberately — and only work if SAFE_MODE=false AND your program allows them.
set -uo pipefail

B="http://127.0.0.1:8000"
T="${1:-}"
if [ -z "$T" ]; then echo "usage: ./engage.sh <target-url>   e.g. ./engage.sh https://app.example.com"; exit 1; fi

# Optional API token (export ACO_TOKEN=... if you set API_TOKEN in .env)
HDR=(); [ -n "${ACO_TOKEN:-}" ] && HDR=(-H "X-API-Token: ${ACO_TOKEN}")

jq_show(){ python3 -m json.tool 2>/dev/null || cat; }
step(){ echo; echo "========== $* =========="; }

step "0. Scope / safety check"
curl -s "${HDR[@]}" "$B/health" | jq_show
echo ">> Confirm the 'scope' above includes your target, and note safe_mode. Ctrl-C to abort."
sleep 4

step "1. Tech fingerprint (whatweb)"
curl -s "${HDR[@]}" -X POST "$B/scan/whatweb?target=$T" | jq_show

step "2. WAF detect (wafw00f + builtin)"
curl -s "${HDR[@]}" -X POST "$B/firewall/detect?target=$T" | jq_show

step "3. Attack-surface map"
curl -s "${HDR[@]}" -X POST "$B/attack-surfaces?target=$T" | jq_show

step "4. AI attack-chain plan (analysis only, from stored findings)"
curl -s "${HDR[@]}" -X POST "$B/chains/generate?target=$T" | jq_show

step "5. Report (saved to report.md / report.sarif)"
curl -s "${HDR[@]}" "$B/report?target=$T" > report.md
curl -s "${HDR[@]}" "$B/report?target=$T&format=sarif" > report.sarif
echo "Saved: report.md , report.sarif"

cat <<EOF

========== ACTIVE steps (run deliberately; need SAFE_MODE=false + program permission) ==========
  curl ${HDR[*]} -X POST "$B/scan/nuclei?target=$T&severity=low,medium,high,critical"
  curl ${HDR[*]} -X POST "$B/scan/sqlmap?target=$T/path%3Fq=test&tamper=space2comment,randomcase"
  curl ${HDR[*]} -X POST "$B/scan/xsstrike?target=$T/path%3Fq=test"
  curl ${HDR[*]} -X POST "$B/firewall/adaptive-boundary?target=$T"
Audit trail:  curl ${HDR[*]} "$B/tool-executions"
EOF

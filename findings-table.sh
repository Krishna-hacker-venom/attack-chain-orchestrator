#!/usr/bin/env bash
# ============================================================================
# findings-table.sh — pretty-print /candidate-findings as a readable table
# instead of raw JSON.
#
#   ./findings-table.sh                                   # all findings
#   ./findings-table.sh http://zero.webappsecurity.com/   # only this target
#   ./findings-table.sh --md http://zero.webappsecurity.com/   # markdown (pasteable)
#   ./findings-table.sh --csv > findings.csv              # CSV export
#
# Override the API base with  API_BASE=http://host:port ./findings-table.sh
# Read-only: just GETs the local API and formats it.
# ============================================================================
set -uo pipefail
cd "$(dirname "$0")"
B="${API_BASE:-http://127.0.0.1:8000}"

FMT=table
case "${1:-}" in
  --md)  FMT=md;  shift ;;
  --csv) FMT=csv; shift ;;
esac
TARGET="${1:-}"

curl -s -m20 "$B/candidate-findings" \
  | TARGET="$TARGET" FMT="$FMT" python3 -c '
import sys, os, json, csv
from app.services.finding_match import targets_match   # shared target-matching (tested)

FMT    = os.environ.get("FMT", "table")
TARGET = os.environ.get("TARGET", "")

try:
    rows = json.load(sys.stdin)
except Exception as e:
    sys.exit(f"could not read API response as JSON: {e}")
if not isinstance(rows, list):
    sys.exit(f"unexpected API response (not a list): {rows!r:.200}")

# Filter by target client-side. targets_match() normalizes host so the table behaves
# identically for http://h, https://h, h, h/ and h/path, while keeping distinct ports
# (localhost:3000 vs :8899) separate. Same rule the API uses.
if TARGET:
    rows = [r for r in rows if targets_match(TARGET, r.get("target"))]

RANK = {"High": 0, "Medium": 1, "Low": 2, "Informational": 3}
rows.sort(key=lambda r: (RANK.get(r.get("risk"), 9), r.get("source_tool") or "",
                         r.get("alert_name") or ""))

def g(r, k): return (r.get(k) or "") if r.get(k) is not None else ""

cols = [("RISK", "risk", 6), ("SRC", "source_tool", 11), ("STATUS", "status", 10),
        ("OWASP", "owasp_category", 22), ("FINDING", "alert_name", 40), ("URL", "url", 44)]

if not rows:
    tgt = (" for " + TARGET) if TARGET else ""
    print("No findings" + tgt + ".")
    sys.exit(0)

if FMT == "csv":
    w = csv.writer(sys.stdout)
    w.writerow([c[0] for c in cols] + ["CONF", "AFFECTED_URLS"])
    for r in rows:
        w.writerow([g(r, c[1]) for c in cols] + [g(r, "confidence"), g(r, "affected_urls_count")])
    sys.exit(0)

def trunc(s, n): s = str(s); return s if len(s) <= n else s[: n - 1] + "…"

if FMT == "md":
    print("| " + " | ".join(c[0] for c in cols) + " |")
    print("|" + "|".join("---" for _ in cols) + "|")
    for r in rows:
        print("| " + " | ".join(trunc(g(r, c[1]), 60).replace("|", "\\|") for c in cols) + " |")
else:  # fixed-width terminal table
    def line(vals): print("  ".join(trunc(v, c[2]).ljust(c[2]) for v, c in zip(vals, cols)))
    line([c[0] for c in cols])
    print("  ".join("-" * c[2] for c in cols))
    for r in rows:
        line([g(r, c[1]) for c in cols])

# severity summary
from collections import Counter
sev = Counter(r.get("risk") for r in rows)
summary = "  ".join(f"{k}:{sev[k]}" for k in ["High", "Medium", "Low", "Informational"] if sev.get(k))
print()
print(f"total: {len(rows)}   " + summary + (f"   (target: {TARGET})" if TARGET else ""))
'

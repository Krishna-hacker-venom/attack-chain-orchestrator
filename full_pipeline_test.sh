#!/bin/bash
echo "===== 1. Infra Check ====="
echo -n "ZAP (8090): "
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:8090/JSON/core/view/version/

echo -n "Juice Shop (3000): "
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:3000/

echo -n "API (8000): "
curl -s -o /dev/null -w "%{http_code}\n" http://localhost:8000/health

echo ""
echo "===== 2. Trigger ZAP Scan via API ====="
RESPONSE=$(curl -s -X POST "http://localhost:8000/scan/zap/full?target=http://localhost:3000")
echo "$RESPONSE"
SCAN_ID=$(echo "$RESPONSE" | python3 -c "import sys,json; print(json.load(sys.stdin).get('scan_id',''))")
echo "Scan ID: $SCAN_ID"

if [ -z "$SCAN_ID" ]; then
  echo "❌ FAILED: No scan_id returned. Stopping."
  exit 1
fi

echo ""
echo "===== 3. Poll scan status (checks every 15s, max 10 min) ====="
for i in $(seq 1 40); do
  STATUS=$(curl -s "http://localhost:8000/scan/zap/$SCAN_ID" | python3 -c "import sys,json; print(json.load(sys.stdin).get('status','unknown'))")
  echo "[$i] Status: $STATUS"
  if [ "$STATUS" == "completed" ] || [ "$STATUS" == "failed" ]; then
    break
  fi
  sleep 15
done

echo ""
echo "===== 4. Final scan result (findings + AI chain) ====="
curl -s "http://localhost:8000/scan/zap/$SCAN_ID" | python3 -m json.tool

echo ""
echo "===== 5. Candidate findings in DB ====="
curl -s "http://localhost:8000/candidate-findings" | python3 -c "
import sys,json
data = json.load(sys.stdin)
print(f'Total findings in DB: {len(data)}')
for f in data[:5]:
    print(f\"  - id={f.get('id')} | {f.get('alert_name')} | risk={f.get('risk')} | status={f.get('status')}\")
"

echo ""
echo "===== SUMMARY ====="
if [ "$STATUS" == "completed" ]; then
  echo "✅ PIPELINE WORKING END-TO-END"
else
  echo "❌ PIPELINE ISSUE — status was: $STATUS"
fi

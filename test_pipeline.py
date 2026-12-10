from app.services.zap_adapter import ZapAdapter
from app.services.finding_correlator import correlate_and_filter

adapter = ZapAdapter()
raw = adapter.run_full_scan("http://localhost:3000")

result = correlate_and_filter(raw)

print(f"Total raw: {len(raw)}")
print(f"Deduped (to_save): {len(result['to_save'])}")
print(f"Chain-plan eligible (to_chain_plan): {len(result['to_chain_plan'])}")

print("\n--- Sample deduped findings ---")
for f in result["to_save"][:5]:
    print(f"[{f['risk']}] {f['name']} — {len(f['affected_urls'])} URL(s)")

#!/usr/bin/env python3
"""
testdrive.py — exercise the new capabilities against a live target, READ-ONLY
(no DB writes, no server/scope dependency). Run from the project root with the venv:

    source .venv/bin/activate
    python testdrive.py                     # defaults to http://localhost:3000
    python testdrive.py http://localhost:3000

Shows, grounded in real data:
  1. Tech fingerprint  (what recon can extract from the target)
  2. CVE grounding     (REAL CVEs from NVD/OSV for detected components)
  3. Validator         (HYPOTHESIS findings re-checked -> VALIDATED/REJECTED + proof)
"""
import asyncio
import collections
import logging
import sys

# Silence the app's SQLAlchemy echo=True INFO spam so this report reads clean.
# logging.disable is global and overrides per-logger levels that echo=True forces on.
logging.disable(logging.INFO)

TARGET = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:3000"

from app.services.fingerprint import fingerprint_tech
from app.services.cve_lookup import lookup
from app.services.validator import validate_finding
from app.services.evidence import to_evidence_kwargs, summarize_evidence


def section(n, title):
    print(f"\n{'='*70}\n{n}. {title}\n{'='*70}")


def run_fingerprint():
    section(1, f"TECH FINGERPRINT  —  {TARGET}")
    comps = fingerprint_tech(TARGET)
    if not comps:
        print("  (no components detected — modern bundled SPA / stripped headers)")
    for c in comps:
        print(f"  - {c['name']}"
              + (f" {c['version']}" if c['version'] else " (version unknown)")
              + f"   [{c['ecosystem'] or 'generic'}]   via {c['evidence']}")
    return comps


def run_cve(comps):
    section(2, "CVE GROUNDING  (real CVEs from NVD / OSV — never hallucinated)")
    any_ver = [c for c in comps if c["version"]]
    if not any_ver:
        print("  No versioned component to look up for this target.")
        print("  (Demo that the live source works — jquery 1.12.0 via OSV:)")
        for r in lookup("jquery", version="1.12.0", ecosystem="npm", limit=3):
            print(f"    {r['id']}  [{r['severity']}]  {r['summary'][:70]}")
        return
    for c in any_ver:
        recs = lookup(c["name"], version=c["version"], ecosystem=c["ecosystem"], limit=4)
        print(f"  {c['name']} {c['version']}  ->  {len(recs)} CVE(s)")
        for r in recs:
            sev = r.get("severity") or (f"CVSS {r['cvss']}" if r.get("cvss") else "-")
            print(f"    {r['id']}  [{sev}]  {r['summary'][:70]}")


async def run_validator():
    section(3, "VALIDATOR  (re-check HYPOTHESIS findings -> VALIDATED / REJECTED)")
    from sqlalchemy import select
    from app.core.database import AsyncSessionLocal
    from app.models.finding import CandidateFinding, FindingStatus
    async with AsyncSessionLocal() as db:
        rows = (await db.execute(
            select(CandidateFinding)
            .where(CandidateFinding.target.like(f"{TARGET}%"))
            .where(CandidateFinding.status == FindingStatus.HYPOTHESIS)
            .order_by(CandidateFinding.id).limit(40)
        )).scalars().all()
    if not rows:
        print(f"  No HYPOTHESIS findings stored for {TARGET}. Run a scan first "
              f"(e.g. POST /scan/nuclei or /scan/zap/full).")
        return
    tally = collections.Counter()
    sample = None
    for f in rows:
        v = await asyncio.to_thread(validate_finding, alert_name=f.alert_name,
                                    url=f.url, param=f.param, owasp=f.owasp_category)
        tally[v["verdict"]] += 1
        if v["verdict"] == "VALIDATED" and v.get("evidence") and sample is None:
            kw = to_evidence_kwargs(v["evidence"], target=f.target, finding_id=f.id)
            sample = (f.alert_name, summarize_evidence(kw["content"]))
    print(f"  checked {len(rows)} HYPOTHESIS findings -> {dict(tally)}")
    if sample:
        name, p = sample
        print(f"\n  sample reproducible proof — {name}:")
        print(f"    reproduce : {p['curl']}")
        print(f"    response  : HTTP {p['status']}  sha256 {(p['sha256'] or '')[:16]}")
        print(f"    verdict   : {p['note']}")


def main():
    comps = run_fingerprint()
    run_cve(comps)
    asyncio.run(run_validator())
    print(f"\n{'='*70}\ndone. give feedback on any section above.\n{'='*70}")


if __name__ == "__main__":
    main()

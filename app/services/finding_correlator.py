"""
Finding Correlator — ZapAdapter ke raw normalized findings ko:
1. Dedup karta hai (same alert + param multiple URLs par repeat hota hai)
2. Severity ke hisaab se filter karta hai (chain_planner ko sirf High/Medium chahiye)
"""

from typing import List, Dict


def correlate_and_filter(raw_findings: List[dict]) -> Dict[str, list]:
    """
    raw_findings: ZapAdapter.run_full_scan() ka normalized output.
    Har finding dict mein kam se kam ye keys hoti hain:
        name, risk, confidence, url, param, description, solution, cweid, wascid, evidence

    Returns:
        {
            "to_save": [...],        # saare deduped findings (DB mein save karne ke liye)
            "to_chain_plan": [...]   # sirf High/Medium (chain_planner ko bhejne ke liye)
        }
    """
    seen = {}
    deduped = []

    for f in raw_findings:
        key = (f["name"], f.get("param"))
        if key not in seen:
            new_finding = dict(f)
            new_finding["affected_urls"] = [f["url"]]
            seen[key] = new_finding
            deduped.append(new_finding)
        else:
            seen[key]["affected_urls"].append(f["url"])

    high_medium = [f for f in deduped if f["risk"] in ("High", "Medium")]

    return {"to_save": deduped, "to_chain_plan": high_medium}

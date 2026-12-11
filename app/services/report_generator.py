"""
app/services/report_generator.py

Report Generator (spec Module 8). Assembles everything stored for a target —
candidate findings, planned/executed attack chains, and the audit trail — into a
structured dict and a human-readable Markdown report.

Pure data-in/data-out: the route passes already-loaded rows, so this module does
no DB or network I/O and is easy to test.
"""

from collections import Counter
from datetime import datetime, timezone
from typing import Any


SEV_ORDER = ["Critical", "High", "Medium", "Low", "Informational"]


def build_report_data(target: str, findings: list, chains: list,
                      steps_by_chain: dict, audits: list) -> dict[str, Any]:
    by_sev = Counter(f.risk.value if f.risk else "Informational" for f in findings)
    by_owasp = Counter(f.owasp_category or "Unclassified" for f in findings)
    by_tool = Counter(f.source_tool for f in findings)

    audit_summary = Counter((a.tool_name, a.result) for a in audits)

    return {
        "target": target,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "totals": {
            "findings": len(findings),
            "chains": len(chains),
            "by_severity": dict(by_sev),
            "by_owasp": dict(by_owasp),
            "by_tool": dict(by_tool),
        },
        "findings": [
            {
                "id": f.id, "tool": f.source_tool, "severity": f.risk.value if f.risk else None,
                "owasp": f.owasp_category, "alert_name": f.alert_name, "url": f.url,
                "param": f.param, "status": f.status.value if f.status else None,
                "evidence": f.raw_evidence,
            } for f in findings
        ],
        "chains": [
            {
                "chain_id": c.chain_id, "objective": c.objective, "status": c.status.value,
                "source": c.source,
                "steps": [
                    {
                        "step_number": s.step_number, "tool": s.tool, "action": s.action,
                        "status": s.status.value if s.status else None,
                        "payload": s.payload, "success_criteria": s.success_criteria,
                    } for s in steps_by_chain.get(c.chain_id, [])
                ],
            } for c in chains
        ],
        "audit_summary": [
            {"tool": tool, "result": result, "count": n}
            for (tool, result), n in sorted(audit_summary.items())
        ],
    }


def render_markdown(data: dict) -> str:
    t = data["totals"]
    out: list[str] = []
    out.append(f"# Attack Chain Orchestrator — Report")
    out.append(f"**Target:** `{data['target']}`  ")
    out.append(f"**Generated:** {data['generated_at']}")
    out.append("")

    # Executive summary
    out.append("## 1. Executive Summary")
    out.append(f"- **Findings:** {t['findings']}")
    sev_line = ", ".join(f"{s}: {t['by_severity'].get(s, 0)}" for s in SEV_ORDER
                         if t['by_severity'].get(s))
    out.append(f"- **By severity:** {sev_line or 'none'}")
    if t["by_owasp"]:
        out.append("- **By OWASP category:**")
        for cat, n in sorted(t["by_owasp"].items(), key=lambda x: -x[1]):
            out.append(f"    - {cat}: {n}")
    out.append(f"- **Attack chains:** {t['chains']}")
    out.append("")

    # Findings
    out.append("## 2. Candidate Findings")
    if data["findings"]:
        out.append("| ID | Tool | Severity | OWASP | Finding | URL | Status |")
        out.append("|----|------|----------|-------|---------|-----|--------|")
        for f in data["findings"]:
            out.append(
                f"| {f['id']} | {f['tool']} | {f['severity'] or '-'} | "
                f"{f['owasp'] or '-'} | {(f['alert_name'] or '')[:60]} | "
                f"{(f['url'] or '')[:60]} | {f['status'] or '-'} |"
            )
    else:
        out.append("_No findings stored for this target._")
    out.append("")

    # Chains
    out.append("## 3. Attack Chains")
    if data["chains"]:
        for c in data["chains"]:
            out.append(f"### Chain `{c['chain_id'][:8]}` — {c['status']}")
            if c["objective"]:
                out.append(f"**Objective:** {c['objective']}")
            out.append(f"_source: {c['source']}_")
            out.append("")
            if c["steps"]:
                out.append("| # | Tool | Status | Action | Success criteria |")
                out.append("|---|------|--------|--------|------------------|")
                for s in c["steps"]:
                    out.append(
                        f"| {s['step_number']} | {s['tool'] or '-'} | {s['status'] or '-'} | "
                        f"{(s['action'] or '')[:55]} | {(s['success_criteria'] or '')[:45]} |"
                    )
            out.append("")
    else:
        out.append("_No attack chains for this target._")
    out.append("")

    # Evidence appendix
    out.append("## 4. Evidence")
    ev = [f for f in data["findings"] if f.get("evidence")]
    if ev:
        for f in ev:
            out.append(f"- **[{f['id']}] {f['alert_name']}** ({f['url']})")
            out.append(f"    > {str(f['evidence'])[:300]}")
    else:
        out.append("_No evidence captured._")
    out.append("")

    # Audit trail
    out.append("## 5. Activity / Audit Trail")
    if data["audit_summary"]:
        out.append("| Tool | Result | Count |")
        out.append("|------|--------|-------|")
        for a in data["audit_summary"]:
            out.append(f"| {a['tool']} | {a['result']} | {a['count']} |")
    else:
        out.append("_No audit records for this target._")
    out.append("")
    out.append("---")
    out.append("_All findings are HYPOTHESES pending human validation. Generated by "
               "Attack Chain Orchestrator._")
    return "\n".join(out)


_SARIF_LEVEL = {"Critical": "error", "High": "error", "Medium": "warning",
                "Low": "note", "Informational": "note"}


def render_sarif(data: dict) -> dict:
    """Render the findings as a SARIF 2.1.0 document (for CI / security tooling)."""
    results = []
    for f in data["findings"]:
        results.append({
            "ruleId": f.get("owasp") or f.get("alert_name") or "finding",
            "level": _SARIF_LEVEL.get(f.get("severity"), "note"),
            "message": {"text": f"{f.get('alert_name')} ({f.get('tool')}) — "
                                f"{(f.get('evidence') or '')[:200]}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.get("url") or data["target"]}
                }
            }],
            "properties": {"severity": f.get("severity"), "status": f.get("status"),
                           "tool": f.get("tool")},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Attack Chain Orchestrator",
                "informationUri": "https://example.local/aco",
                "rules": [],
            }},
            "results": results,
        }],
    }

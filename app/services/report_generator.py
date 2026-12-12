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
_STATUS_RANK = {"VALIDATED": 0, "HYPOTHESIS": 1, "REJECTED": 2}


def _dedup(findings: list) -> list:
    """Collapse findings that repeat across scans/runs (same alert_name + url + param)
    into one representative + a duplicate count. Prefer VALIDATED over HYPOTHESIS over
    REJECTED so the surviving row is the most informative one."""
    groups: dict = {}
    for f in findings:
        groups.setdefault((f.alert_name, f.url, f.param), []).append(f)
    reps = []
    for g in groups.values():
        g.sort(key=lambda f: _STATUS_RANK.get(f.status.value if f.status else "HYPOTHESIS", 1))
        reps.append((g[0], len(g)))
    return reps


def build_report_data(target: str, findings: list, chains: list,
                      steps_by_chain: dict, audits: list,
                      evidence_by_finding: dict | None = None) -> dict[str, Any]:
    raw_count = len(findings)
    reps = _dedup(findings)
    uniq = [r for r, _ in reps]
    by_sev = Counter(f.risk.value if f.risk else "Informational" for f in uniq)
    by_owasp = Counter(f.owasp_category or "Unclassified" for f in uniq)
    by_tool = Counter(f.source_tool for f in uniq)
    by_status = Counter(f.status.value if f.status else "HYPOTHESIS" for f in uniq)

    audit_summary = Counter((a.tool_name, a.result) for a in audits)
    evidence_by_finding = evidence_by_finding or {}

    return {
        "target": target,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "totals": {
            "findings": len(uniq),
            "raw_findings": raw_count,
            "duplicates_collapsed": raw_count - len(uniq),
            "chains": len(chains),
            "by_severity": dict(by_sev),
            "by_owasp": dict(by_owasp),
            "by_tool": dict(by_tool),
            "by_status": dict(by_status),
            "validated": by_status.get("VALIDATED", 0),
            "rejected": by_status.get("REJECTED", 0),
        },
        "findings": [
            {
                "id": f.id, "tool": f.source_tool, "severity": f.risk.value if f.risk else None,
                "owasp": f.owasp_category, "alert_name": f.alert_name, "url": f.url,
                "param": f.param, "status": f.status.value if f.status else None,
                "confidence": f.confidence,
                "duplicate_count": dup,
                "evidence": f.raw_evidence,
                # Reproducible proof (gap #4): curl + response snippet + integrity hash,
                # captured by the validator. None when the finding was never re-observed.
                "proof": evidence_by_finding.get(f.id),
            } for f, dup in reps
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
    dup_note = (f"  _(deduplicated from {t['raw_findings']}; "
                f"{t['duplicates_collapsed']} repeats collapsed)_"
                if t.get("duplicates_collapsed") else "")
    out.append(f"- **Findings:** {t['findings']}{dup_note}")
    out.append(f"- **Validated (evidence-backed):** {t.get('validated', 0)}  ·  "
               f"**Rejected (false positives):** {t.get('rejected', 0)}")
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
        out.append("| ID | Tool | Severity | OWASP | Finding | URL | Status | Confidence |")
        out.append("|----|------|----------|-------|---------|-----|--------|------------|")
        for f in data["findings"]:
            name = (f['alert_name'] or '')[:60]
            if (f.get('duplicate_count') or 1) > 1:
                name += f" (×{f['duplicate_count']})"
            out.append(
                f"| {f['id']} | {f['tool']} | {f['severity'] or '-'} | "
                f"{f['owasp'] or '-'} | {name} | "
                f"{(f['url'] or '')[:60]} | {f['status'] or '-'} | {f.get('confidence') or '-'} |"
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

    # Evidence appendix — reproducible proof (gap #4). Findings that the validator
    # re-observed carry a curl repro + captured response; the rest show raw evidence.
    out.append("## 4. Evidence")
    proven = [f for f in data["findings"] if f.get("proof")]
    if proven:
        out.append("_The findings below were re-observed non-destructively; each carries a "
                   "copy-paste reproduction and the captured response._")
        out.append("")
        for f in proven:
            p = f["proof"]
            conf = f.get("confidence") or "-"
            out.append(f"### [{f['id']}] {f['alert_name']} — {f.get('status') or '-'} "
                       f"(confidence: {conf})")
            if p.get("note"):
                out.append(f"- **Verdict:** {p['note']}")
            out.append(f"- **Reproduce:**")
            out.append("```bash")
            out.append(p.get("curl") or "")
            out.append("```")
            out.append(f"- **Response:** HTTP {p.get('status')}  ·  "
                       f"sha256 `{(p.get('sha256') or '')[:16]}…`")
            snippet = (p.get("snippet") or "").strip()
            if snippet:
                out.append("```http")
                out.append(snippet[:400])
                out.append("```")
            out.append("")
    raw = [f for f in data["findings"] if not f.get("proof") and f.get("evidence")]
    if raw:
        out.append("**Other findings (raw scanner evidence, not yet re-validated):**")
        for f in raw:
            out.append(f"- **[{f['id']}] {f['alert_name']}** ({f['url']})")
            out.append(f"    > {str(f['evidence'])[:300]}")
    if not proven and not raw:
        out.append("_No evidence captured. Run POST /findings/validate to attach "
                   "reproducible evidence._")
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
        proof = f.get("proof") or {}
        msg = f"{f.get('alert_name')} ({f.get('tool')})"
        if proof.get("note"):
            msg += f" — {proof['note']}"
        elif f.get("evidence"):
            msg += f" — {str(f.get('evidence'))[:200]}"
        results.append({
            "ruleId": f.get("owasp") or f.get("alert_name") or "finding",
            "level": _SARIF_LEVEL.get(f.get("severity"), "note"),
            "message": {"text": msg},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.get("url") or data["target"]}
                }
            }],
            "properties": {"severity": f.get("severity"), "status": f.get("status"),
                           "confidence": f.get("confidence"), "tool": f.get("tool"),
                           "reproduce": proof.get("curl"),
                           "response_status": proof.get("status"),
                           "response_sha256": proof.get("sha256")},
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

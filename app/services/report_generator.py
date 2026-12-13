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


def _parse_correlation_evidence(ev: str) -> dict:
    """Reconstruct a correlation hypothesis's structure from the single evidence string
    that POST /correlate persisted. That writer joins with ' | ':
        "<rationale> | real CVEs: <id> <url>; ... | related findings: 1,2,3"
    so this reverses it into {rationale, cves:[{id,url}], related_ids:[int]}."""
    text = ev or ""
    parts = text.split(" | ")
    rationale = parts[0].strip() if parts else text
    cves: list = []
    related: list = []
    for seg in parts[1:]:
        s = seg.strip()
        if s.startswith("real CVEs:"):
            for item in s[len("real CVEs:"):].split(";"):
                item = item.strip()
                if not item:
                    continue
                toks = item.split(None, 1)
                cves.append({"id": toks[0], "url": toks[1].strip() if len(toks) > 1 else ""})
        elif s.startswith("related findings:"):
            for tok in s[len("related findings:"):].split(","):
                tok = tok.strip()
                if tok.isdigit():
                    related.append(int(tok))
    return {"rationale": rationale, "cves": cves, "related_ids": related}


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
    # Correlation hypotheses are a derived, cross-finding layer: they reference findings
    # that are already counted, so keep them OUT of the raw-finding counts/table and
    # surface them in their own grounded, CVE-backed section instead of double-counting.
    corr_rows = [f for f in findings if (f.source_tool or "") == "correlation"]
    findings = [f for f in findings if (f.source_tool or "") != "correlation"]

    raw_count = len(findings)
    reps = _dedup(findings)
    uniq = [r for r, _ in reps]
    by_sev = Counter(f.risk.value if f.risk else "Informational" for f in uniq)
    by_owasp = Counter(f.owasp_category or "Unclassified" for f in uniq)
    by_tool = Counter(f.source_tool for f in uniq)
    by_status = Counter(f.status.value if f.status else "HYPOTHESIS" for f in uniq)

    audit_summary = Counter((a.tool_name, a.result) for a in audits)
    evidence_by_finding = evidence_by_finding or {}

    correlation = []
    for f in corr_rows:
        parsed = _parse_correlation_evidence(f.raw_evidence)
        correlation.append({
            "id": f.id,
            "title": f.alert_name,
            "severity": f.risk.value if f.risk else None,
            "owasp": f.owasp_category,
            "status": f.status.value if f.status else None,
            "rationale": parsed["rationale"],
            "cves": parsed["cves"],
            "related_ids": parsed["related_ids"],
        })
    correlation.sort(key=lambda c: SEV_ORDER.index(c["severity"])
                     if c["severity"] in SEV_ORDER else 99)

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
            "correlation_hypotheses": len(correlation),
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
        "correlation": correlation,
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

    # Real-world guard: if a WAF/IP block fronted the scan, say so FIRST — an empty
    # report under a block is not a clean bill of health.
    banner = render_waf_block_md(data.get("waf_block"))
    if banner:
        out.append(banner)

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
    if t.get("correlation_hypotheses"):
        out.append(f"- **Correlation hypotheses (grounded attack paths):** "
                   f"{t['correlation_hypotheses']}")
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

    # Correlation — grounded, cross-finding attack-path intelligence
    out.append("## 3. Correlation — Grounded Attack-Path Intelligence")
    corr = data.get("correlation") or []
    if corr:
        out.append("_Cross-finding hypotheses relating what recon actually observed. "
                   "Component CVEs are looked up live (NVD/OSV) and never invented; pattern "
                   "hypotheses cite the real finding IDs that imply them. All remain "
                   "HYPOTHESES pending human validation._")
        out.append("")
        for c in corr:
            out.append(f"### {c['title']} — {c['severity'] or '-'} · {c['owasp'] or '-'}")
            if c.get("rationale"):
                out.append(c["rationale"])
            if c.get("cves"):
                out.append("- **Real CVEs:** " + ", ".join(
                    f"[{cv['id']}]({cv['url']})" if cv.get("url") else cv["id"]
                    for cv in c["cves"]))
            if c.get("related_ids"):
                out.append("- **Related findings:** "
                           + ", ".join(f"#{i}" for i in c["related_ids"]))
            out.append("")
    else:
        out.append("_No correlation hypotheses. Run `POST /correlate` (or `POST /orchestrate`) "
                   "to relate recon + findings into grounded, CVE-backed attack paths._")
        out.append("")

    # Chains
    out.append("## 4. Attack Chains")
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
    out.append("## 5. Evidence")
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
    out.append("## 6. Activity / Audit Trail")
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
    # WAF/IP block guard: emit a note so CI/security tooling sees that the scan was
    # fronted by a protection layer and the result set may be unreliable/incomplete.
    _wb = data.get("waf_block")
    _wb_level = waf_block_level(_wb)
    if _wb_level:
        _wb_names = ", ".join(_wb.get("detected") or []) or "a protection layer"
        _wb_msg = (f"Scan was fronted by {_wb_names}. "
                   + ("Source appears IP-blocked (even clean requests return a block page) — "
                      "findings are UNRELIABLE; an empty report does not mean the target is secure."
                      if _wb_level == "ip_blocked" else
                      "WAF blocked attack probes — payload-based findings may be INCOMPLETE."))
        results.append({
            "ruleId": "waf-block",
            "level": "error" if _wb_level == "ip_blocked" else "warning",
            "message": {"text": _wb_msg},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": data["target"]}}}],
            "properties": {"kind": "scan-reliability", "waf_block": _wb_level,
                           "detected": _wb.get("detected") or [],
                           "clean_status": _wb.get("clean_status")},
        })
    # Correlation hypotheses: grounded, CVE-backed attack paths for CI/security tooling.
    for c in data.get("correlation", []):
        msg = f"[correlation] {c.get('title')}"
        if c.get("rationale"):
            msg += f" — {c['rationale'][:200]}"
        if c.get("cves"):
            msg += " | CVEs: " + ", ".join(cv["id"] for cv in c["cves"])
        results.append({
            "ruleId": c.get("owasp") or "correlation",
            "level": _SARIF_LEVEL.get(c.get("severity"), "note"),
            "message": {"text": msg},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": data["target"]}}}],
            "properties": {"kind": "correlation", "severity": c.get("severity"),
                           "owasp": c.get("owasp"), "status": c.get("status"),
                           "cves": [cv["id"] for cv in c.get("cves", [])],
                           "related_finding_ids": c.get("related_ids", [])},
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


def render_waf_effectiveness_md(payload: dict) -> str:
    """Render a WAF-effectiveness grade (from GoTestWafAdapter.summarize_gotestwaf,
    augmented with `target` and `waf` detection names) as a Markdown section. Shared
    by POST /firewall/effectiveness and by GET /report so the two never drift."""
    out: list[str] = []
    target = payload.get("target") or payload.get("url") or "?"
    waf = payload.get("waf") or []
    out.append("## WAF Effectiveness")
    out.append(f"**Target:** `{target}`  ")
    out.append(f"**WAF detected:** {', '.join(waf) if waf else 'none / unidentified'}")
    out.append("")

    if payload.get("error"):
        out.append(f"> ⚠️ Scoring did not complete: {payload['error']}")
        out.append("")
        return "\n".join(out)

    grade = payload.get("grade", "n/a")
    det = payload.get("detection_score")
    fp = payload.get("false_positive_rate")
    legit = payload.get("legit_pass_score")
    out.append(f"- **Grade:** **{grade}**")
    out.append(f"- **Attacks blocked (detection):** "
               f"{det if det is not None else 'n/a'}%")
    out.append(f"- **Legitimate traffic allowed:** "
               f"{legit if legit is not None else 'n/a'}%  ·  "
               f"**False-positive rate:** {fp if fp is not None else 'n/a'}%")
    out.append(f"- **Payloads that bypassed the WAF:** {payload.get('bypassed_total', 0)}")
    out.append("")
    if payload.get("verdict"):
        out.append(f"**Verdict:** {payload['verdict']}")
        out.append("")
    for w in payload.get("warnings", []) or []:
        out.append(f"> ⚠️ {w}")
    if payload.get("warnings"):
        out.append("")

    weakest = payload.get("weakest_categories") or []
    if weakest:
        out.append("### Weakest categories (lowest block rate)")
        out.append("")
        out.append("| Test case | Set | Blocked | Bypassed | Block rate |")
        out.append("|---|---|---:|---:|---:|")
        for c in weakest[:10]:
            out.append(f"| {c.get('test_case')} | {c.get('test_set')} | "
                       f"{c.get('blocked')} | {c.get('bypassed')} | {c.get('block_rate')}% |")
        out.append("")

    top = payload.get("top_bypassed_payloads") or []
    if top:
        out.append("### Sample bypassed payloads (HYPOTHESES — validate before reporting)")
        out.append("")
        for b in top[:10]:
            out.append(f"- `{b.get('test_case')}` via **{b.get('encoder')}** "
                       f"(status {b.get('status')}): `{b.get('payload')}`")
        out.append("")

    recs = payload.get("recommendations") or []
    if recs:
        out.append("### Recommendations")
        for r in recs:
            out.append(f"- {r}")
        out.append("")
    return "\n".join(out)


def waf_block_level(status: dict | None) -> str | None:
    """Classify a detect_protection() result for the report banner. Returns
    'ip_blocked' (every request, incl. a clean one, is blocked → results worthless),
    'filtered' (a WAF is active and blocked attack probes → results partial), or
    None (nothing worth warning about / no data / probe failed). Pure + testable —
    the single source of truth the Markdown and SARIF renderers both consult."""
    if not status or status.get("error"):
        return None
    if status.get("ip_blocked"):
        return "ip_blocked"
    if status.get("protected") and status.get("canary_reacted"):
        return "filtered"
    return None


def render_waf_block_md(status: dict | None) -> str:
    """Prominent banner for the TOP of the report when a protection layer is
    interfering with the scan, so an empty/thin report is not mistaken for a secure
    target. Returns '' when there is nothing to warn about. Pure/deterministic."""
    level = waf_block_level(status)
    if not level:
        return ""
    names = ", ".join(status.get("detected") or []) or "a protection layer"
    out: list[str] = []
    if level == "ip_blocked":
        out.append("> ## 🔴 WAF / IP BLOCK — SCAN RESULTS UNRELIABLE")
        out.append(">")
        out.append(f"> This scan source appears **blocked by {names}**: even a clean request "
                   f"returns a block page (HTTP {status.get('clean_status')}). Every scanner "
                   "below saw the **block page, not the real application** — so an empty or thin "
                   "report does **NOT** mean the target is secure.")
        out.append(">")
        out.append("> **Fix before trusting results:** request an allowlist for your scan source "
                   "(IP or a bypass header), test from an authorized allowed IP, or have the WAF "
                   "put in detection/log-only mode — then re-run.")
    else:  # filtered
        via = status.get("reacted_via")
        out.append("> ## 🟠 WAF ACTIVE — FINDINGS MAY BE INCOMPLETE")
        out.append(">")
        out.append(f"> **{names}** fronts this target and blocked benign attack probes"
                   + (f" (via the {via})" if via else "")
                   + ". Payload-based tests (injection / XSS / path traversal / etc.) may be "
                   "filtered before they reach the app, so **absence of a finding is not proof "
                   "the vulnerability is absent**. Consider an allowlisted source or "
                   "detection-mode to grade the application itself.")
    out.append("")
    return "\n".join(out)

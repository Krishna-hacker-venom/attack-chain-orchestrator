"""
app/services/correlation.py

Correlation engine — relate what recon ACTUALLY observed and suggest what
vulnerabilities could follow, each tied to a real-world example:
  * an outdated component  -> the real CVEs that affected that exact tech+version
                              (from app.services.cve_lookup — never invented)
  * a combination of findings -> the attack it enables, referencing the real
                              finding ids that imply it (grounded, not hallucinated)

The LLM is used only to narrate; filter_hallucinated_cves() strips any CVE id the
model emits that was not really looked up. Every hypothesis stays a HYPOTHESIS and
flows into the validate -> report pipeline.
"""

import re
from typing import Callable, Optional

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")

# OWASP labels — identical strings to app/core/owasp.classify() output.
_A01 = "A01:2021 - Broken Access Control"
_A03 = "A03:2021 - Injection"
_A05 = "A05:2021 - Security Misconfiguration"
_A06 = "A06:2021 - Vulnerable and Outdated Components"

_HEADER_HINTS = ("strict-transport-security", "hsts", "x-frame-options",
                 "x-content-type-options", "referrer-policy", "permissions-policy",
                 "anti-clickjacking", "clickjacking")


def filter_hallucinated_cves(text: str, valid_ids: set) -> str:
    """Replace any CVE-id in text that is NOT in the real looked-up set. The hard
    anti-hallucination guard for LLM narration."""
    if not text:
        return text
    return _CVE_RE.sub(
        lambda m: m.group(0) if m.group(0) in valid_ids else "[unverified-CVE-removed]",
        text)


def _sev_from_cves(records: list) -> str:
    best = 0.0
    label = "Low"
    for r in records:
        sc = r.get("cvss")
        if isinstance(sc, (int, float)):
            best = max(best, float(sc))
        lab = (r.get("severity") or "").upper()
        if lab in ("CRITICAL",) and label not in ("Critical",):
            label = "Critical"
        elif lab in ("HIGH",) and label not in ("Critical", "High"):
            label = "High"
        elif lab in ("MEDIUM", "MODERATE") and label in ("Low",):
            label = "Medium"
    if best >= 9.0:
        return "Critical"
    if best >= 7.0:
        return "High"
    if best >= 4.0 and label == "Low":
        return "Medium"
    return label


def component_hypotheses(cve_map: dict) -> list:
    """One hypothesis per detected component that has real CVEs (A06).

    Components whose version is UNKNOWN are skipped: without a version, a keyword CVE
    lookup matches every historical CVE for the product (e.g. ancient CVE-1999-* for a
    bare 'java'/'tomcat'), which is pure noise, not an actionable finding. Pin the
    version (recon or manual) to assess those — absence here is honest, not a miss."""
    out = []
    for comp, recs in (cve_map or {}).items():
        if not recs:
            continue
        name, version = comp
        if not version:
            continue  # version unknown -> CVE list isn't actionable; suppress the noise
        cves = [{"id": r["id"], "summary": r.get("summary", ""), "cvss": r.get("cvss"),
                 "severity": r.get("severity"), "url": r.get("url")} for r in recs]
        examples = "; ".join(f"{c['id']} ({c.get('severity') or c.get('cvss') or '-'})"
                             for c in cves[:4])
        out.append({
            "title": f"Outdated component: {name} {version or ''}".strip(),
            "owasp": _A06, "severity": _sev_from_cves(recs),
            "rationale": (f"Recon detected {name} {version or '(version unknown)'}. Real "
                          f"CVEs affecting this component: {examples}."),
            "cves": cves, "related_finding_ids": [], "source": "component",
        })
    return out


def pattern_hypotheses(findings: list) -> list:
    """Deterministic relationship rules over the real findings. Each fires only when
    its triggering findings exist, and cites their ids (grounded)."""
    live = [f for f in (findings or []) if (f.get("status") or "HYPOTHESIS") != "REJECTED"]

    def match(*subs):
        hits = []
        for f in live:
            n = (f.get("alert_name") or "").lower()
            if any(s in n for s in subs):
                hits.append(f)
        return hits

    cors = match("cross-domain", "cross domain", "cors")
    csp = [f for f in live if "content security policy" in (f.get("alert_name") or "").lower()
           and ("not set" in (f.get("alert_name") or "").lower()
                or "header not set" in (f.get("alert_name") or "").lower())]
    dirlist = match("directory listing", "directory browsing")
    headers = match(*_HEADER_HINTS)
    infodisc = match("information disclosure")

    def ids(fs):
        return [f.get("id") for f in fs if f.get("id") is not None]

    out = []
    if cors and csp:
        out.append({
            "title": "Client-side script injection → cross-origin data exfiltration",
            "owasp": _A05, "severity": "High",
            "rationale": ("A permissive CORS policy combined with a missing "
                          "Content-Security-Policy lets an injected or third-party script "
                          "read cross-origin responses and exfiltrate data to an attacker "
                          "origin."),
            "cves": [], "related_finding_ids": ids(cors) + ids(csp), "source": "pattern",
        })
    if dirlist:
        files = "; ".join((f.get("evidence") or "")[:120] for f in dirlist if f.get("evidence"))
        out.append({
            "title": "Sensitive data exposure via directory listing",
            "owasp": _A01, "severity": "High",
            "rationale": ("An exposed directory listing lets an unauthenticated user "
                          "enumerate and download sensitive files." + (f" Observed: {files}" if files else "")),
            "cves": [], "related_finding_ids": ids(dirlist), "source": "pattern",
        })
    if csp and not cors:
        out.append({
            "title": "Reflected/stored XSS not mitigated (no CSP)",
            "owasp": _A03, "severity": "Medium",
            "rationale": ("With no Content-Security-Policy, any reflected or stored HTML "
                          "injection executes unrestricted in the victim's browser."),
            "cves": [], "related_finding_ids": ids(csp), "source": "pattern",
        })
    if headers:
        out.append({
            "title": "Missing security headers enable clickjacking / transport downgrade",
            "owasp": _A05, "severity": "Low",
            "rationale": ("Absent framing/transport headers allow UI-redress (clickjacking) "
                          "and protocol-downgrade attacks."),
            "cves": [], "related_finding_ids": ids(headers), "source": "pattern",
        })
    if infodisc:
        out.append({
            "title": "Information disclosure aids targeted attacks",
            "owasp": _A01, "severity": "Low",
            "rationale": ("Leaked comments/metadata give an attacker internal detail to "
                          "craft a more precise attack."),
            "cves": [], "related_finding_ids": ids(infodisc), "source": "pattern",
        })
    return out


def correlate(target: str, *, cve_map: dict, findings: list,
              narrate: Optional[Callable[[str], str]] = None) -> dict:
    """Build the full correlation result. `narrate` (optional) is an LLM callable that
    turns the facts into prose; its output is CVE-filtered against the real id set."""
    hyps = component_hypotheses(cve_map) + pattern_hypotheses(findings)
    valid_ids = {c["id"] for recs in (cve_map or {}).values() for c in
                 ([{"id": r["id"]} for r in recs])}
    narrative = None
    if narrate and hyps:
        facts = "\n".join(f"- {h['title']} [{h['owasp']}] ({h['severity']}): {h['rationale']}"
                          for h in hyps)
        try:
            narrative = filter_hallucinated_cves(narrate(facts), valid_ids)
        except Exception:
            narrative = None
    return {
        "target": target,
        "component_count": len(cve_map or {}),
        "hypotheses": hyps,
        "narrative": narrative,
    }

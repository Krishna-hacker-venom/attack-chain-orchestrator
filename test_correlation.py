"""
Correlation engine tests — hermetic (no network; cve_map + findings injected).
Proves hypotheses are GROUNDED in real findings/CVEs and that LLM narration can
never introduce a CVE id that wasn't really looked up.
"""
from app.services.correlation import (component_hypotheses, pattern_hypotheses,
                                       correlate, filter_hallucinated_cves)


def test_component_hypothesis_from_real_cves():
    cve_map = {("jquery", "1.12.0"): [
        {"id": "CVE-2020-11022", "summary": "XSS in jQuery", "cvss": None, "severity": "MODERATE",
         "url": "https://osv.dev/x"}]}
    hyps = component_hypotheses(cve_map)
    assert len(hyps) == 1
    h = hyps[0]
    assert "jquery" in h["title"].lower() and h["owasp"].startswith("A06")
    assert h["cves"][0]["id"] == "CVE-2020-11022"


def test_pattern_cors_plus_csp_gives_exfil_hypothesis():
    findings = [
        {"id": 1, "alert_name": "Cross-Domain Misconfiguration", "status": "VALIDATED"},
        {"id": 2, "alert_name": "Content Security Policy (CSP) Header Not Set", "status": "VALIDATED"},
    ]
    hyps = pattern_hypotheses(findings)
    titles = [h["title"] for h in hyps]
    assert any("exfiltration" in t for t in titles)
    exfil = next(h for h in hyps if "exfiltration" in h["title"])
    assert set(exfil["related_finding_ids"]) == {1, 2}   # grounded in the real findings


def test_pattern_ignores_rejected_findings():
    findings = [{"id": 9, "alert_name": "Cross-Domain Misconfiguration", "status": "REJECTED"}]
    assert pattern_hypotheses(findings) == []


def test_directory_listing_hypothesis():
    findings = [{"id": 5, "alert_name": "Directory Listing Enabled", "status": "VALIDATED",
                 "evidence": "exposes incident-support.kdbx"}]
    hyps = pattern_hypotheses(findings)
    assert any(h["owasp"].startswith("A01") and "kdbx" in h["rationale"] for h in hyps)


def test_filter_strips_hallucinated_cves():
    valid = {"CVE-2020-11022"}
    txt = "Use CVE-2020-11022 (real) but not CVE-9999-0001 (made up)."
    out = filter_hallucinated_cves(txt, valid)
    assert "CVE-2020-11022" in out
    assert "CVE-9999-0001" not in out and "[unverified-CVE-removed]" in out


def test_correlate_narration_is_cve_filtered():
    cve_map = {("jquery", "1.12.0"): [{"id": "CVE-2020-11022", "summary": "x", "cvss": None,
                                       "severity": "MODERATE", "url": "u"}]}
    # A malicious/hallucinating narrator that injects a fake CVE id.
    narrate = lambda facts: "Likely path references CVE-2020-11022 and also CVE-1234-5678."
    res = correlate("http://t", cve_map=cve_map, findings=[], narrate=narrate)
    assert "CVE-2020-11022" in res["narrative"]
    assert "CVE-1234-5678" not in res["narrative"]
    assert res["component_count"] == 1 and res["hypotheses"]

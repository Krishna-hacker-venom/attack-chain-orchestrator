"""
Reproducible-report tests (Step 4 of the #1/#4/#5 fix).

Proves the report turns captured evidence into client-ready proof:
  - validated/rejected counts in the executive summary
  - per-finding confidence
  - a curl reproduction + captured response for re-observed findings
  - the same proof surfaced in SARIF properties
"""
import json
from types import SimpleNamespace

from app.services.report_generator import build_report_data, render_markdown, render_sarif


def _val(v):
    return SimpleNamespace(value=v)


def _finding(id, name, sev="Medium", status="VALIDATED", conf="high", tool="zap",
             owasp="A05:2021", url="http://t/x", param=None, raw=None):
    return SimpleNamespace(id=id, source_tool=tool, risk=_val(sev), owasp_category=owasp,
                           alert_name=name, url=url, param=param, status=_val(status),
                           confidence=conf, raw_evidence=raw)


def _proof(status=200):
    return {"curl": "curl -s -i 'http://t/x'", "status": status,
            "snippet": "<html>no CSP here</html>", "sha256": "deadbeef0000",
            "note": "VALIDATED: content-security-policy confirmed missing", "url": "http://t/x"}


def test_report_counts_and_proof_attached():
    findings = [_finding(1, "CSP Header Not Set", status="VALIDATED"),
                _finding(2, "X-Frame-Options Missing", status="REJECTED", conf="false-positive")]
    data = build_report_data("http://t", findings, [], {}, [], {1: _proof()})
    assert data["totals"]["validated"] == 1 and data["totals"]["rejected"] == 1
    f1 = next(f for f in data["findings"] if f["id"] == 1)
    assert f1["confidence"] == "high" and f1["proof"]["status"] == 200


def test_markdown_has_repro_and_counts():
    findings = [_finding(1, "CSP Header Not Set")]
    md = render_markdown(build_report_data("http://t", findings, [], {}, [], {1: _proof()}))
    assert "Validated (evidence-backed):** 1" in md
    assert "curl -s -i 'http://t/x'" in md          # reproduction present
    assert "confidence: high" in md
    assert "HTTP 200" in md                          # captured response surfaced


def test_sarif_carries_reproduction():
    findings = [_finding(1, "CSP Header Not Set")]
    sarif = render_sarif(build_report_data("http://t", findings, [], {}, [], {1: _proof()}))
    props = sarif["runs"][0]["results"][0]["properties"]
    assert props["confidence"] == "high"
    assert props["reproduce"] == "curl -s -i 'http://t/x'"
    assert props["response_sha256"] == "deadbeef0000"


def test_dedup_collapses_repeats_and_prefers_validated():
    # Same (alert_name, url, param) three times: 2 HYPOTHESIS + 1 VALIDATED.
    findings = [
        _finding(1, "Cross-Domain Misconfiguration", status="HYPOTHESIS", conf="unverified"),
        _finding(2, "Cross-Domain Misconfiguration", status="VALIDATED", conf="medium"),
        _finding(3, "Cross-Domain Misconfiguration", status="HYPOTHESIS", conf="unverified"),
        _finding(4, "CSP Header Not Set", status="VALIDATED"),
    ]
    data = build_report_data("http://t", findings, [], [], [])
    assert data["totals"]["findings"] == 2          # collapsed 4 -> 2 unique
    assert data["totals"]["raw_findings"] == 4
    assert data["totals"]["duplicates_collapsed"] == 2
    cdm = next(f for f in data["findings"] if f["alert_name"] == "Cross-Domain Misconfiguration")
    assert cdm["status"] == "VALIDATED"             # representative prefers VALIDATED
    assert cdm["duplicate_count"] == 3
    md = render_markdown(data)
    assert "deduplicated from 4" in md and "(×3)" in md


_CORR_EV = ("A permissive CORS policy combined with a missing CSP lets an injected "
            "script exfiltrate data. | real CVEs: CVE-2020-11022 https://osv.dev/x; "
            "CVE-2019-11358 https://nvd.nist.gov/vuln/CVE-2019-11358 | "
            "related findings: 1,2")


def test_correlation_split_out_of_raw_findings():
    # A correlation hypothesis must NOT inflate the raw-finding counts/table; it lives
    # in its own grounded section instead.
    findings = [
        _finding(1, "Cross-Domain Misconfiguration", tool="zap"),
        _finding(2, "CSP Header Not Set", tool="zap"),
        _finding(99, "Client-side script injection -> cross-origin data exfiltration",
                 tool="correlation", sev="High", status="HYPOTHESIS",
                 owasp="A05:2021 - Security Misconfiguration", raw=_CORR_EV),
    ]
    data = build_report_data("http://t", findings, [], {}, [])
    assert data["totals"]["findings"] == 2              # the 2 scanner findings only
    assert data["totals"]["correlation_hypotheses"] == 1
    assert all(f["id"] != 99 for f in data["findings"])  # not in the main table
    c = data["correlation"][0]
    assert c["id"] == 99 and c["severity"] == "High"
    assert [cv["id"] for cv in c["cves"]] == ["CVE-2020-11022", "CVE-2019-11358"]
    assert c["cves"][0]["url"] == "https://osv.dev/x"
    assert c["related_ids"] == [1, 2]


def test_correlation_renders_in_markdown_and_sarif():
    findings = [_finding(99, "Outdated component: jquery 1.12.0", tool="correlation",
                         sev="High", status="HYPOTHESIS",
                         owasp="A06:2021 - Vulnerable and Outdated Components", raw=_CORR_EV)]
    data = build_report_data("http://t", findings, [], {}, [])
    md = render_markdown(data)
    assert "## 3. Correlation — Grounded Attack-Path Intelligence" in md
    assert "## 4. Attack Chains" in md                   # sections renumbered
    assert "[CVE-2020-11022](https://osv.dev/x)" in md    # real CVE linked
    assert "Related findings:** #1, #2" in md
    assert "Correlation hypotheses (grounded attack paths):** 1" in md
    sarif = render_sarif(data)
    corr = [r for r in sarif["runs"][0]["results"]
            if r["properties"].get("kind") == "correlation"]
    assert len(corr) == 1
    assert corr[0]["properties"]["cves"] == ["CVE-2020-11022", "CVE-2019-11358"]
    assert corr[0]["level"] == "error"                   # High -> error


def test_empty_correlation_shows_prompt_and_no_sarif_noise():
    data = build_report_data("http://t", [_finding(1, "CSP Header Not Set")], [], {}, [])
    assert data["correlation"] == []
    md = render_markdown(data)
    assert "No correlation hypotheses" in md
    sarif = render_sarif(data)
    assert not any(r["properties"].get("kind") == "correlation"
                   for r in sarif["runs"][0]["results"])


def test_report_without_evidence_still_works():
    # Back-compat: no evidence_by_finding arg at all.
    findings = [_finding(1, "Some Info", status="HYPOTHESIS", conf=None)]
    data = build_report_data("http://t", findings, [], {}, [])
    assert data["findings"][0]["proof"] is None
    md = render_markdown(data)
    assert "Attack Chain Orchestrator" in md

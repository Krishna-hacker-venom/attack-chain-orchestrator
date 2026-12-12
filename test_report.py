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


def test_report_without_evidence_still_works():
    # Back-compat: no evidence_by_finding arg at all.
    findings = [_finding(1, "Some Info", status="HYPOTHESIS", conf=None)]
    data = build_report_data("http://t", findings, [], {}, [])
    assert data["findings"][0]["proof"] is None
    md = render_markdown(data)
    assert "Attack Chain Orchestrator" in md

"""
Gap 3 — kill the "version unknown" CVE noise.

Two fixes:
  1) component_hypotheses() skips any component whose version is unknown — without a
     version a keyword CVE lookup matches every historical CVE (e.g. ancient
     CVE-1999-* for a bare 'java'/'tomcat'), which is noise, not a finding.
  2) the fingerprinter canonicalizes "Apache-Coyote/1.1" -> tomcat with NO version
     (the 1.1 is the Coyote connector protocol, not the Tomcat version).

Together: `Server: Apache-Coyote/1.1` no longer produces an A06 hypothesis dumping
irrelevant CVEs.
"""
from app.services.correlation import component_hypotheses
from app.services.fingerprint import _from_headers

REC = {"id": "CVE-2020-1938", "summary": "Ghostcat", "cvss": 9.8,
       "severity": "CRITICAL", "url": "https://nvd.nist.gov/vuln/detail/CVE-2020-1938"}


def test_version_unknown_component_is_suppressed():
    # empty-string version (how correlate stores "no version") -> suppressed
    assert component_hypotheses({("tomcat", ""): [REC]}) == []
    # None version -> suppressed too
    assert component_hypotheses({("java", None): [REC]}) == []


def test_versioned_component_still_emits():
    hyps = component_hypotheses({("tomcat", "9.0.30"): [REC]})
    assert len(hyps) == 1
    assert "tomcat" in hyps[0]["title"].lower()
    assert "9.0.30" in hyps[0]["title"]
    assert hyps[0]["cves"][0]["id"] == "CVE-2020-1938"


def test_mixed_map_keeps_only_versioned():
    cve_map = {("tomcat", ""): [REC], ("jquery", "1.12.0"): [REC]}
    hyps = component_hypotheses(cve_map)
    titles = " ".join(h["title"].lower() for h in hyps)
    assert "jquery" in titles
    assert "tomcat" not in titles


def test_apache_coyote_canonicalized_to_tomcat_without_version():
    out = {}
    _from_headers(out, {"server": "Apache-Coyote/1.1"})
    # keyed by (name, version or "")
    assert ("tomcat", "") in out
    assert ("apache-coyote", "1.1") not in out
    assert out[("tomcat", "")]["version"] is None
    # evidence still records what was actually seen
    assert "Apache-Coyote/1.1" in out[("tomcat", "")]["evidence"]


def test_normal_server_header_unaffected():
    out = {}
    _from_headers(out, {"server": "nginx/1.18.0"})
    assert ("nginx", "1.18.0") in out
    assert out[("nginx", "1.18.0")]["version"] == "1.18.0"


def test_coyote_end_to_end_no_hypothesis():
    # fingerprint -> (tomcat, None) -> correlate would key it ("tomcat","") ->
    # component_hypotheses suppresses it. Simulate that join:
    out = {}
    _from_headers(out, {"server": "Apache-Coyote/1.1"})
    (name, _), rec = list(out.items())[0]
    cve_map = {(rec["name"], rec["version"] or ""): [REC]}
    assert component_hypotheses(cve_map) == []

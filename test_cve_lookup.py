"""
CVE lookup tests (correlation Step 2a) — hermetic: network is monkeypatched, so no
real NVD/OSV calls. Proves parsing, the privacy guarantee (target never sent), the
anti-hallucination id set, and graceful degradation.
"""
import json
import pytest

from app.services import cve_lookup


@pytest.fixture(autouse=True)
def _no_sleep_no_cache(monkeypatch):
    monkeypatch.setattr(cve_lookup.time, "sleep", lambda *a, **k: None)
    cve_lookup._cache.clear()
    cve_lookup._last_nvd[0] = 0.0


_NVD_PAYLOAD = {"vulnerabilities": [{"cve": {
    "id": "CVE-2020-11022",
    "descriptions": [{"lang": "en", "value": "jQuery before 3.5.0 XSS via HTML from untrusted sources."}],
    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 6.1, "baseSeverity": "MEDIUM"}}]},
}}]}

_OSV_PAYLOAD = {"vulns": [{
    "id": "GHSA-gxr4-xjj5-5px2", "aliases": ["CVE-2020-11022"],
    "summary": "Potential XSS vulnerability in jQuery",
    "database_specific": {"severity": "MODERATE"},
}]}


def test_nvd_parsing(monkeypatch):
    monkeypatch.setattr(cve_lookup, "_http_json", lambda *a, **k: _NVD_PAYLOAD)
    recs = cve_lookup.query_nvd("jquery", version="1.12.0")
    assert recs and recs[0]["id"] == "CVE-2020-11022"
    assert recs[0]["source"] == "nvd" and recs[0]["cvss"] == 6.1
    assert recs[0]["severity"] == "MEDIUM"
    assert recs[0]["url"].endswith("CVE-2020-11022")


def test_osv_prefers_cve_alias(monkeypatch):
    monkeypatch.setattr(cve_lookup, "_http_json", lambda *a, **k: _OSV_PAYLOAD)
    recs = cve_lookup.query_osv("jquery", version="1.12.0", ecosystem="npm")
    assert recs and recs[0]["id"] == "CVE-2020-11022"   # CVE alias, not the GHSA id
    assert recs[0]["source"] == "osv"


def test_privacy_only_generic_token_sent(monkeypatch):
    """The target host/URL must NEVER be sent to NVD/OSV — only the product token."""
    seen = {}

    def _spy(url, data=None, timeout=20):
        seen["url"] = url
        seen["data"] = data
        return _NVD_PAYLOAD

    monkeypatch.setattr(cve_lookup, "_http_json", _spy)
    cve_lookup.query_nvd("jquery")
    assert "jquery" in seen["url"]
    assert "localhost" not in seen["url"] and "juice" not in seen["url"].lower()
    assert seen["data"] is None  # NVD is a GET; no body carrying anything


def test_disabled_returns_empty(monkeypatch):
    monkeypatch.setattr(cve_lookup, "_enabled", lambda: False)
    assert cve_lookup.query_nvd("jquery") == []
    assert cve_lookup.query_osv("jquery", ecosystem="npm") == []


def test_network_error_is_graceful(monkeypatch):
    def _boom(*a, **k):
        raise OSError("no egress")
    monkeypatch.setattr(cve_lookup, "_http_json", _boom)
    assert cve_lookup.query_nvd("jquery") == []
    assert cve_lookup.query_osv("jquery", ecosystem="npm") == []


def test_valid_cve_ids_guard():
    recs = [{"id": "CVE-2020-11022"}, {"id": "GHSA-x"}, {"nope": 1}]
    assert cve_lookup.valid_cve_ids(recs) == {"CVE-2020-11022", "GHSA-x"}


def test_lookup_routes_osv_when_ecosystem(monkeypatch):
    calls = {"osv": 0, "nvd": 0}
    monkeypatch.setattr(cve_lookup, "query_osv", lambda *a, **k: calls.__setitem__("osv", calls["osv"] + 1) or [])
    monkeypatch.setattr(cve_lookup, "query_nvd", lambda *a, **k: calls.__setitem__("nvd", calls["nvd"] + 1) or [])
    cve_lookup.lookup("jquery", version="1.12.0", ecosystem="npm")
    cve_lookup.lookup("apache", version="2.4")
    assert calls == {"osv": 1, "nvd": 1}

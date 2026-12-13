"""
Dalfox adapter tests — hermetic (no Docker, no network).

Locks the JSON parser (`parse_dalfox_json`) against the real dalfox v3 schema captured
from a live run, the legacy bare-array schema, and the type->severity mapping, plus the
engagement rate-cap flags. The rate-cap invariant is also enforced centrally in
test_engagement_rate_cap.py; these keep the dalfox-specific shape locked.
"""

import json
import pytest

from app.tools.dalfox_adapter import parse_dalfox_json, _TYPE_SEVERITY
from app.core.config import settings
from app.core import engagement as eng


# A trimmed copy of a real dalfox v3.3.0 `--format json` report (findings + meta).
_V3_REPORT = json.dumps({
    "findings": [
        {"type": "V", "severity": "High", "cwe": "CWE-79", "param": "name",
         "method": "GET", "inject_type": "inHTML", "location": "Query",
         "detection_method": "reflection", "confidence": "high",
         "data": "http://h/?name=%3Csvg%20onload%3Dalert(1)%3E",
         "payload": "<svg onload=alert(1)>", "evidence": "DOM verification successful"},
        {"type": "R", "severity": "Medium", "cwe": "CWE-79", "param": "q",
         "method": "GET", "data": "http://h/?q=x", "payload": "\"><script>",
         "evidence": "reflected"},
        {"type": "G", "severity": "Low", "param": None, "payload": "",
         "evidence": "grep: php error"},
    ],
    "meta": {"dalfox_version": "3.3.0", "findings_count": 3, "total_requests": 40},
})


def test_parses_v3_findings_and_meta():
    out = parse_dalfox_json(_V3_REPORT)
    assert out["meta"]["dalfox_version"] == "3.3.0"
    assert len(out["findings"]) == 3
    v = out["findings"][0]
    assert v["type"] == "V" and v["kind"] == "verified" and v["severity"] == "high"
    assert v["param"] == "name" and v["tool"] == "dalfox"
    assert v["url"].startswith("http://h/?name=")
    assert v["cwe"] == "CWE-79"


def test_type_severity_mapping():
    # V is the only exploitable-grade signal; R/A need confirmation; G/I are context.
    assert _TYPE_SEVERITY["V"][0] == "high"
    assert _TYPE_SEVERITY["R"][0] == "medium"
    assert _TYPE_SEVERITY["A"][0] == "medium"
    assert _TYPE_SEVERITY["G"][0] == "info"
    out = parse_dalfox_json(_V3_REPORT)
    kinds = {f["type"]: f["severity"] for f in out["findings"]}
    assert kinds == {"V": "high", "R": "medium", "G": "info"}


def test_parses_legacy_bare_array():
    legacy = json.dumps([{"type": "V", "severity": "High", "param": "p",
                          "data": "http://h/?p=1", "payload": "<x>"}])
    out = parse_dalfox_json(legacy)
    assert len(out["findings"]) == 1 and out["findings"][0]["kind"] == "verified"
    assert out["meta"] == {}


def test_tolerates_leading_noise_before_json():
    noisy = "8:14AM WARN some banner line\n" + _V3_REPORT
    out = parse_dalfox_json(noisy)
    assert len(out["findings"]) == 3


def test_empty_and_garbage_return_empty_dict():
    assert parse_dalfox_json("") == {}
    assert parse_dalfox_json("   ") == {}
    assert parse_dalfox_json("not json at all") == {}


def test_rate_cap_flags_use_global_rate_limit():
    saved = settings.engagement_rps
    settings.engagement_rps = 4
    try:
        flags = eng.dalfox_flags()
        assert "--rate-limit" in flags and flags[flags.index("--rate-limit") + 1] == "4"
        assert "--workers" in flags and flags[flags.index("--workers") + 1] == "1"
    finally:
        settings.engagement_rps = saved

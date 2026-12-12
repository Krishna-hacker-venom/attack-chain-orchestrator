"""
SAST tier tests (semgrep + codeql) — hermetic, no binaries / no network.

Covers the two things that must not regress:
  1. The filesystem scope guard confines SAST to the allowed roots (the analog of
     ScopeGuard for hosts): `..`/symlink/absolute escapes are rejected.
  2. Each adapter's SARIF/JSON parsing maps severity + CWE -> OWASP correctly, and
     degrades to a clean {'error': ...} when the binary is missing.

The real `semgrep`/`codeql` binaries aren't required: we feed canned tool output to
the adapters' `_parse()` and point the bin env var at a nonexistent path.
"""
import json
import os

import pytest

from app.core.owasp import classify, UNCLASSIFIED
from app.core.scope_guard import resolve_local_path_in_scope, ScopePathError
from app.tools.semgrep_adapter import SemgrepAdapter
from app.tools.codeql_adapter import CodeqlAdapter

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))


# ---------------------------------------------------------------- path scope guard
def test_path_in_scope_resolves():
    real = resolve_local_path_in_scope("app/core/owasp.py", allowed_roots=[PROJECT_ROOT])
    assert real == os.path.join(PROJECT_ROOT, "app", "core", "owasp.py")


def test_path_escape_is_rejected():
    for bad in ("/etc/passwd", "../../../../etc/passwd", "~/.ssh/id_rsa"):
        with pytest.raises(ScopePathError):
            resolve_local_path_in_scope(bad, allowed_roots=[PROJECT_ROOT])


def test_missing_path_is_rejected():
    with pytest.raises(ScopePathError):
        resolve_local_path_in_scope("app/core/does-not-exist.py", allowed_roots=[PROJECT_ROOT])


# ------------------------------------------------------------------ semgrep parse
def test_semgrep_parse_maps_severity_and_owasp():
    canned = json.dumps({
        "results": [{
            "check_id": "python.lang.security.dangerous-eval",
            "path": "app/x.py",
            "start": {"line": 12}, "end": {"line": 12},
            "extra": {
                "severity": "ERROR",
                "message": "Detected eval() on user input",
                "lines": "eval(data)",
                "metadata": {"cwe": ["CWE-95: Eval Injection"], "confidence": "HIGH",
                             "category": "security"},
            },
        }],
        "errors": [],
    })
    out = SemgrepAdapter._parse(canned, "app")
    assert len(out) == 1
    f = out[0]
    assert f["tool"] == "semgrep"
    assert f["severity"] == "High"           # ERROR -> High
    assert f["url"] == "app/x.py:12"
    assert classify(f) == "A03:2021 - Injection"   # driven by CWE-95


def test_semgrep_errors_without_findings_surface_as_error():
    canned = json.dumps({"results": [], "errors": [{"message": "ruleset needs login"}]})
    out = SemgrepAdapter._parse(canned, "app")
    assert len(out) == 1 and "error" in out[0]


def test_semgrep_missing_binary_is_graceful(monkeypatch):
    monkeypatch.setenv("SEMGREP_BIN", "/nonexistent/semgrep-xyz")
    # Re-read the module-level bin via a fresh adapter call path: execute() uses the
    # module constant, so patch it directly too.
    import app.tools.semgrep_adapter as mod
    monkeypatch.setattr(mod, "SEMGREP_BIN", "/nonexistent/semgrep-xyz")
    out = SemgrepAdapter().execute(PROJECT_ROOT)
    assert len(out) == 1 and "error" in out[0] and "not installed" in out[0]["error"]


# ------------------------------------------------------------------- codeql parse
def test_codeql_parse_maps_security_severity_and_cwe():
    sarif = {
        "runs": [{
            "tool": {"driver": {"name": "CodeQL", "rules": [{
                "id": "py/sql-injection",
                "properties": {"tags": ["security", "external/cwe/cwe-089"],
                               "security-severity": "8.8", "problem.severity": "error"},
            }]}},
            "results": [{
                "ruleId": "py/sql-injection",
                "level": "error",
                "message": {"text": "This query depends on a user-provided value."},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": "app/db.py"},
                    "region": {"startLine": 42}}}],
            }],
        }],
    }
    out = CodeqlAdapter._parse(sarif, "app")
    assert len(out) == 1
    f = out[0]
    assert f["tool"] == "codeql"
    assert f["severity"] == "High"            # security-severity 8.8 -> High
    assert f["url"] == "app/db.py:42"
    assert f["cwe"] == ["089"]
    assert classify(f) == "A03:2021 - Injection"


def test_codeql_severity_bands():
    assert CodeqlAdapter._sev("9.1", "warning") == "Critical"
    assert CodeqlAdapter._sev("7.0", "note") == "High"
    assert CodeqlAdapter._sev("4.0", "error") == "Medium"
    assert CodeqlAdapter._sev(None, "warning") == "Medium"   # falls back to level
    assert CodeqlAdapter._sev(None, None) == "Informational"


def test_codeql_missing_binary_is_graceful(monkeypatch):
    import app.tools.codeql_adapter as mod
    monkeypatch.setattr(mod, "CODEQL_BIN", "/nonexistent/codeql-xyz")
    out = CodeqlAdapter().execute(PROJECT_ROOT, language="python")
    assert len(out) == 1 and "error" in out[0] and "not installed" in out[0]["error"]


def test_codeql_language_autodetect_on_this_repo():
    # This repo is predominantly Python.
    assert CodeqlAdapter()._detect_language(PROJECT_ROOT) == "python"

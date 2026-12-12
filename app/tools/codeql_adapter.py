"""
app/tools/codeql_adapter.py

CodeQL adapter — SAST (static source-code analysis) tier, deeper/dataflow-based
counterpart to the semgrep adapter. Builds a CodeQL database from a LOCAL source
tree and runs the language's security query suite, then parses the SARIF output.

Needs the CodeQL CLI on PATH (download from github.com/github/codeql-cli-binaries,
or set CODEQL_BIN) plus the query packs it resolves the suite from. Read-only over a
path confined by resolve_local_path_in_scope() at the route — never touches a remote
target, so it is detection-only and safe in any scan-mode. When the CLI is absent it
degrades to a clear {'error': ...} instead of failing the request. Findings map to
OWASP via app.core.owasp.classify() (the CWE in each rule's SARIF tags drives it).
"""

import json
import os
import shutil
import subprocess
import tempfile
from typing import List, Dict

CODEQL_BIN = os.environ.get("CODEQL_BIN", "codeql")

# Primary source extension -> CodeQL language, for autodetection.
_EXT_LANG = {
    ".py": "python", ".js": "javascript", ".jsx": "javascript", ".ts": "javascript",
    ".tsx": "javascript", ".java": "java", ".go": "go", ".rb": "ruby",
    ".cs": "csharp", ".cpp": "cpp", ".cc": "cpp", ".c": "cpp", ".swift": "swift",
}
_LEVEL_SEV = {"error": "High", "warning": "Medium", "note": "Low", "none": "Informational"}


class CodeqlAdapter:
    def __init__(self, timeout: int = 1800):
        self.timeout = timeout

    def execute(self, path: str, language: "str | None" = None,
                timeout: "int | None" = None) -> List[Dict]:
        tmo = timeout or self.timeout
        binp = shutil.which(CODEQL_BIN) or (CODEQL_BIN if os.path.isfile(CODEQL_BIN) else None)
        if binp is None:
            return [{"error": "codeql CLI not installed "
                              "(github.com/github/codeql-cli-binaries, or set CODEQL_BIN)"}]
        lang = language or self._detect_language(path)
        if not lang:
            return [{"error": "could not detect a CodeQL-supported language; pass language=..."}]

        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "db")
            sarif = os.path.join(tmp, "out.sarif")
            create = [binp, "database", "create", db, "--language=" + lang,
                      "--source-root=" + path, "--overwrite", "-q"]
            err = self._run(create, tmo)
            if err is not True:
                return [err]
            analyze = [binp, "database", "analyze", db, f"{lang}-security-extended.qls",
                       "--format=sarif-latest", "--output=" + sarif, "--rerun", "-q"]
            err = self._run(analyze, tmo)
            if err is not True:
                return [err]
            try:
                with open(sarif) as f:
                    data = json.load(f)
            except (FileNotFoundError, json.JSONDecodeError) as e:
                return [{"error": f"codeql produced no readable SARIF: {e}"}]
            return self._parse(data, path)

    @staticmethod
    def _run(cmd: list, tmo: int):
        """Run a codeql subprocess; return True on success or an {'error': ...} dict."""
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=tmo, check=False)
        except subprocess.TimeoutExpired:
            return {"error": "codeql timeout"}
        except FileNotFoundError:
            return {"error": "codeql CLI not installed"}
        if res.returncode != 0:
            return {"error": f"codeql failed: {(res.stderr or res.stdout or '').strip()[:300]}"}
        return True

    @staticmethod
    def _detect_language(path: str) -> "str | None":
        if os.path.isfile(path):
            return _EXT_LANG.get(os.path.splitext(path)[1].lower())
        counts: Dict[str, int] = {}
        for root, _dirs, files in os.walk(path):
            if any(skip in root for skip in (os.sep + ".git", os.sep + "node_modules",
                                             os.sep + ".venv", os.sep + "venv")):
                continue
            for fn in files:
                lang = _EXT_LANG.get(os.path.splitext(fn)[1].lower())
                if lang:
                    counts[lang] = counts.get(lang, 0) + 1
        return max(counts, key=counts.get) if counts else None

    @staticmethod
    def _sev(security_severity, level) -> str:
        try:
            s = float(security_severity)
            if s >= 9.0:
                return "Critical"
            if s >= 7.0:
                return "High"
            if s >= 4.0:
                return "Medium"
            if s > 0:
                return "Low"
        except (TypeError, ValueError):
            pass
        return _LEVEL_SEV.get(str(level or "").lower(), "Informational")

    @classmethod
    def _parse(cls, data: dict, path: str) -> List[Dict]:
        findings: List[Dict] = []
        for run in data.get("runs", []):
            rules = {}
            for rule in ((run.get("tool", {}) or {}).get("driver", {}) or {}).get("rules", []) or []:
                rules[rule.get("id")] = rule
            for res in run.get("results", []):
                rid = res.get("ruleId") or ""
                props = (rules.get(rid, {}) or {}).get("properties", {}) or {}
                tags = props.get("tags", []) or []
                loc = ((res.get("locations") or [{}])[0] or {}).get("physicalLocation", {}) or {}
                uri = (loc.get("artifactLocation") or {}).get("uri")
                line = (loc.get("region") or {}).get("startLine")
                cwes = [t.split("cwe-")[-1] for t in tags if "cwe-" in t]
                findings.append({
                    "tool": "codeql",
                    "name": rid,
                    "file": uri,
                    "line": line,
                    "url": f"{uri}:{line}" if line else uri,
                    "severity": cls._sev(props.get("security-severity"),
                                         res.get("level") or props.get("problem.severity")),
                    "message": (res.get("message") or {}).get("text", ""),
                    "cwe": cwes,                 # classify() reads this first
                    "tags": [str(t).lower() for t in tags],
                    "evidence": None,
                })
        return findings

"""
app/tools/semgrep_adapter.py

Semgrep adapter — SAST (static source-code analysis) tier. Fills the source-code
gap the black-box scanners (ZAP/nuclei/sqlmap/…) cannot cover: it reads the code
itself and flags insecure patterns (eval/exec, SQL built by string concat, hardcoded
secrets, weak crypto, …) mapped to CWE/OWASP.

Thin wrapper around the `semgrep` CLI (`pip install semgrep`, or set SEMGREP_BIN).
Runs read-only over a LOCAL path confined by resolve_local_path_in_scope() at the
route — this adapter never touches a remote target, so it is detection-only and
safe in any scan-mode. Findings map to OWASP via app.core.owasp.classify() (the CWE
in semgrep's metadata drives the mapping).
"""

import json
import os
import shutil
import subprocess
from typing import List, Dict

SEMGREP_BIN = os.environ.get("SEMGREP_BIN", "semgrep")

# semgrep severities -> this project's Severity values (see app/models/finding.py).
_SEV = {"ERROR": "High", "WARNING": "Medium", "INFO": "Informational"}


class SemgrepAdapter:
    def __init__(self, timeout: int = 600):
        self.timeout = timeout

    def execute(self, path: str, config: str = "auto",
                timeout: "int | None" = None) -> List[Dict]:
        """Run semgrep over `path`. `config` is any semgrep ruleset: 'auto', a
        registry pack like 'p/security-audit' / 'p/owasp-top-ten', or a local rules
        file/dir. Returns a list of finding dicts, or a single {'error': ...}."""
        tmo = timeout or self.timeout
        binp = shutil.which(SEMGREP_BIN) or (SEMGREP_BIN if os.path.isfile(SEMGREP_BIN) else None)
        if binp is None:
            return [{"error": "semgrep not installed (pip install semgrep, or set SEMGREP_BIN)"}]
        cmd = [binp, "scan", "--json", "--quiet", "--disable-version-check",
               "--config", config, "--timeout", str(tmo), path]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True,
                                 timeout=tmo + 120, check=False)
        except subprocess.TimeoutExpired:
            return [{"error": "semgrep timeout"}]
        except FileNotFoundError:
            return [{"error": "semgrep not installed"}]
        return self._parse(res.stdout, path, res.stderr)

    @staticmethod
    def _norm_cwe(cwe) -> list:
        if cwe is None:
            return []
        return cwe if isinstance(cwe, (list, tuple)) else [cwe]

    @classmethod
    def _parse(cls, stdout: str, path: str, stderr: str = "") -> List[Dict]:
        try:
            data = json.loads(stdout or "{}")
        except json.JSONDecodeError:
            return [{"error": f"semgrep: could not parse output: {(stderr or stdout or '').strip()[:300]}"}]

        findings: List[Dict] = []
        for r in data.get("results", []):
            extra = r.get("extra", {}) or {}
            meta = extra.get("metadata", {}) or {}
            line = (r.get("start") or {}).get("line")
            fpath = r.get("path")
            cwe = cls._norm_cwe(meta.get("cwe"))
            findings.append({
                "tool": "semgrep",
                "name": r.get("check_id", "semgrep.finding"),
                "file": fpath,
                "line": line,
                "url": f"{fpath}:{line}" if line else fpath,
                "severity": _SEV.get(str(extra.get("severity", "")).upper(), "Informational"),
                "message": extra.get("message", ""),
                "cwe": cwe,                       # classify() reads this first
                "owasp": meta.get("owasp"),
                "tags": [str(c).lower() for c in cwe],
                "confidence": meta.get("confidence"),
                "evidence": (extra.get("lines") or "")[:500],
            })

        # No findings but the scan errored (e.g. ruleset needs registry access / login):
        # surface it as an error instead of silently reporting "0 bugs".
        errs = data.get("errors") or []
        if not findings and errs:
            msgs = "; ".join(str(e.get("message") or e)[:200] for e in errs[:3])
            return [{"error": f"semgrep reported no results, only errors: {msgs}"}]
        return findings

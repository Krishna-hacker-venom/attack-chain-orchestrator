"""
app/tools/testssl_adapter.py

testssl.sh adapter — TLS/SSL configuration scanner, run in the same ephemeral,
network-restricted DockerSandbox pattern as the nuclei/nikto/sqlmap adapters.

Image: drwetter/testssl.sh (entrypoint is `testssl.sh`, so args are passed as
CLI flags directly). JSON output is written to a volume-mounted file and read
back (testssl's stdout is human-formatted, not machine-parseable).

Findings map cleanly to OWASP A02 (Cryptographic Failures) via owasp.classify()
since testssl emits a `cwe` field on most findings.
"""

import json
import os
import tempfile
from typing import Any

from app.core.scope_guard import ScopeGuard
from app.core.docker_sandbox import DockerSandbox

TESTSSL_IMAGE = "drwetter/testssl.sh:latest"

# testssl severities we consider worth surfacing (skip OK/INFO/DEBUG noise).
_INTERESTING = {"LOW", "MEDIUM", "HIGH", "CRITICAL", "WARN"}


class TestsslAdapter:
    def __init__(self, scope_guard: ScopeGuard, timeout: int = 360):
        self.scope_guard = scope_guard
        self.timeout = timeout

    def execute(self, target: str) -> list[dict[str, Any]]:
        """target: host, host:port, or https URL. Returns a list of findings
        (or a single {"error": ...} entry on failure)."""
        self.scope_guard.validate_or_raise(target)

        with tempfile.TemporaryDirectory() as host_tmp:
            container_out = "/data/testssl.json"
            sandbox = DockerSandbox(
                image=TESTSSL_IMAGE, network="host", mem_limit="512m",
                timeout=self.timeout, volumes={host_tmp: "/data"},
            )
            args = [
                "--jsonfile", container_out,
                "--quiet",            # no banner
                "--fast",             # skip slow cipher enumeration
                "--warnings", "batch",  # never prompt
                "--severity", "LOW",  # only emit LOW and above into the JSON
                target,
            ]
            result = sandbox.run(args)

            host_out = os.path.join(host_tmp, "testssl.json")
            try:
                with open(host_out, "r") as f:
                    raw = json.load(f)
            except FileNotFoundError:
                return [{"error": result.get("stderr") or
                         "testssl produced no JSON output (check target reachability/port)"}]
            except json.JSONDecodeError as e:
                return [{"error": f"failed to parse testssl JSON: {e}"}]

            return self._parse(raw, target)

    @staticmethod
    def _parse(raw: Any, target: str) -> list[dict[str, Any]]:
        # testssl --jsonfile emits a flat list of {id, ip, port, severity, finding, cwe, cve}.
        items = raw if isinstance(raw, list) else raw.get("scanResult", [])
        findings = []
        for item in items:
            if not isinstance(item, dict):
                continue
            sev = (item.get("severity") or "").upper()
            if sev not in _INTERESTING:
                continue
            findings.append({
                "tool": "testssl",
                "id": item.get("id", "unknown"),
                "name": item.get("id", "TLS issue"),
                "severity": sev.lower(),
                "finding": item.get("finding", ""),
                "cwe": item.get("cwe"),
                "cve": item.get("cve"),
                "url": f"{item.get('ip', target)}:{item.get('port', '')}".rstrip(":"),
                "tags": ["ssl", "tls"],
            })
        return findings

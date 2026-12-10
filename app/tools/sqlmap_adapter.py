import re
from typing import List, Dict
from app.core.scope_guard import ScopeGuard
from app.core.docker_sandbox import DockerSandbox
from app.core.engagement import sqlmap_flags


class SqlmapAdapter:
    """
    SQLMap ko Docker sandbox mein, DETECTION MODE mein chalata hai.
    --level=1 --risk=1: safest, non-destructive probes only.
    Koi --dump/--os-shell/--sql-shell nahi — exploitation yahan scope se bahar hai.
    """

    def __init__(self, scope_guard: ScopeGuard):
        self.scope_guard = scope_guard
        self.sandbox = DockerSandbox(
            image="parrotsec/sqlmap:latest", timeout=200, network="host",
            mem_limit="512m",
        )

    def execute(self, target: str) -> List[Dict]:
        """target: full URL with query param, e.g. http://host/search?q=test"""
        self.scope_guard.validate_or_raise(target)
        args = [
            "-u", target,
            "--batch",
            "--level=1",
            "--risk=1",
            "--timeout=8",
            "--retries=1",
            "--threads=1",
            "--output-dir=/tmp/sqlmap_output",
            "--disable-coloring",
        ] + sqlmap_flags()
        result = self.sandbox.run(args)
        if not result["ok"] and not result["stdout"]:
            return [{"error": result["stderr"] or "sqlmap sandbox failed"}]
        return self._parse(result["stdout"])

    def _parse(self, out: str) -> List[Dict]:
        """SQLMap ka text console output parse karta hai (koi JSON mode available nahi hai).
        Pattern: 'Parameter: X (METHOD)' ke baad ek ya zyada 'Type:/Title:/Payload:' blocks."""
        findings = []
        current_param, current_method, current_type, current_title = None, None, None, None

        for raw_line in out.splitlines():
            line = raw_line.strip()
            if line.startswith("Parameter:"):
                m = re.match(r"Parameter:\s*(.+?)\s*\(([A-Za-z]+)\)", line)
                if m:
                    current_param, current_method = m.group(1), m.group(2)
            elif line.startswith("Type:") and current_param:
                current_type = line.split("Type:", 1)[1].strip()
            elif line.startswith("Title:") and current_param:
                current_title = line.split("Title:", 1)[1].strip()
            elif line.startswith("Payload:") and current_param:
                payload = line.split("Payload:", 1)[1].strip()
                findings.append({
                    "tool": "sqlmap",
                    "name": "SQL Injection",
                    "template_id": "sqlmap-detect",
                    "parameter": current_param,
                    "method": current_method,
                    "injection_type": current_type,
                    "title": current_title,
                    "payload": payload[:500],
                    "severity": "high",
                    "tags": ["sqli", "injection"],
                })
        return findings

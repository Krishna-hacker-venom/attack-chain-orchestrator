import re
from typing import List, Dict
from app.core.scope_guard import ScopeGuard
from app.core.docker_sandbox import DockerSandbox
from app.core.engagement import sqlmap_flags


# Whitelisted sqlmap tamper scripts (WAF/filter-evasion). Only these names may be
# passed through from the API, so an operator can ask sqlmap to detect injection
# *through* a WAF, without allowing arbitrary strings into the command line. These
# are evasion encodings only — they change how the DETECTION payloads look, they do
# NOT turn on exploitation (no --dump/--os-shell is ever added).
ALLOWED_TAMPERS = {
    "space2comment", "space2dash", "space2hash", "space2mysqlblank", "space2plus",
    "space2randomblank", "charencode", "charunicodeencode", "chardoubleencode",
    "randomcase", "randomcomments", "between", "bluecoat", "equaltolike",
    "greatest", "halfversionedmorekeywords", "ifnull2ifisnull", "modsecurityversioned",
    "modsecurityzeroversioned", "multiplespaces", "percentage", "apostrophemask",
    "apostrophenullencode", "appendnullbyte", "base64encode", "unmagicquotes",
    "versionedkeywords", "versionedmorekeywords", "lowercase", "uppercase",
}


def sanitize_tampers(tamper):
    """Return a de-duped, whitelisted list of tamper script names from a CSV string
    or list; unknown/unsafe names are dropped silently."""
    if not tamper:
        return []
    names = tamper.split(",") if isinstance(tamper, str) else list(tamper)
    out, seen = [], set()
    for n in names:
        n = n.strip().lower()
        if n in ALLOWED_TAMPERS and n not in seen:
            seen.add(n)
            out.append(n)
    return out


class SqlmapAdapter:
    """
    SQLMap ko Docker sandbox mein, DETECTION MODE mein chalata hai.
    --level=1 --risk=1: safest, non-destructive probes only.
    Koi --dump/--os-shell/--sql-shell nahi — exploitation yahan scope se bahar hai.

    Optional `tamper`: whitelisted WAF-bypass evasion scripts (see ALLOWED_TAMPERS).
    Yeh sirf detection payloads ko WAF se nikaalne ke liye encode karta hai —
    exploitation phir bhi off hi rehta hai.
    """

    def __init__(self, scope_guard: ScopeGuard):
        self.scope_guard = scope_guard
        self.sandbox = DockerSandbox(
            image="parrotsec/sqlmap:latest", timeout=200, network="host",
            mem_limit="512m",
        )

    def execute(self, target: str, tamper=None) -> List[Dict]:
        """target: full URL with query param, e.g. http://host/search?q=test
        tamper: optional CSV/list of whitelisted tamper scripts for WAF bypass."""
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
        tampers = sanitize_tampers(tamper)
        if tampers:
            # WAF-bypass mode: evasion encodings + a random UA (common WAF-evasion combo).
            args.append("--tamper=" + ",".join(tampers))
            args.append("--random-agent")
        result = self.sandbox.run(args)
        if not result["ok"] and not result["stdout"]:
            return [{"error": result["stderr"] or "sqlmap sandbox failed"}]
        findings = self._parse(result["stdout"])
        if tampers:
            for f in findings:
                f["tamper"] = tampers
        return findings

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

"""
app/tools/schemathesis_adapter.py

Schemathesis adapter (spec Module 3 vuln discovery — property-based API testing
driven by an OpenAPI/Swagger schema). Thin wrapper around the `schemathesis` CLI
installed in the venv.

Requires a machine-readable OpenAPI schema. Many targets (e.g. OWASP Juice Shop)
only serve the Swagger *UI* HTML, not a JSON/YAML schema; in that case this adapter
returns a clear "no usable schema" result rather than failing — matching the spec's
note that Schemathesis may be skipped when the target has no schema.

Findings map to the OWASP API Security Top 10 (2023) via classify_api().
"""

import json
import re
import shutil
import subprocess
from typing import List, Dict

from app.core.scope_guard import ScopeGuard

# schemathesis >= 3.x CLI; "st" is the short alias, "schemathesis" the full name.
SCHEMATHESIS_BIN = "schemathesis"


class SchemathesisAdapter:
    def __init__(self, scope_guard: ScopeGuard, timeout: int = 300):
        self.scope_guard = scope_guard
        self.timeout = timeout

    def execute(self, schema_url: str, base_url: str | None = None,
                max_examples: int = 20) -> List[Dict]:
        # Both the schema location and the API under test must be in scope.
        self.scope_guard.validate_or_raise(schema_url)
        if base_url:
            self.scope_guard.validate_or_raise(base_url)

        binpath = shutil.which(SCHEMATHESIS_BIN) or shutil.which("st")
        if binpath is None:
            return [{"error": "schemathesis not installed"}]

        # Fail fast if the schema URL serves HTML (Swagger UI) rather than a schema.
        pre = self._schema_looks_usable(schema_url)
        if pre is not None:
            return [pre]

        cmd = [binpath, "run", schema_url,
               "--checks", "all",
               "--max-examples", str(max_examples),
               "--hypothesis-deadline", "5000"]
        if base_url:
            cmd += ["--base-url", base_url]
        # Engagement rate cap (--rate-limit <n>/s) AND identification/auth headers
        # both come from schemathesis_flags() — the single source of truth in
        # app.core.engagement — so property-based fuzzing stays within the program's
        # req/s instead of hammering the API at the default worker rate.
        from app.core.engagement import schemathesis_flags
        cmd += schemathesis_flags()
        try:
            res = subprocess.run(cmd, capture_output=True, text=True,
                                 timeout=self.timeout, check=False)
        except subprocess.TimeoutExpired:
            return [{"error": "schemathesis timeout"}]
        except FileNotFoundError:
            return [{"error": "schemathesis not installed"}]

        return self._parse(res.stdout + "\n" + res.stderr, schema_url)

    @staticmethod
    def _schema_looks_usable(schema_url: str):
        """Return an error-finding dict if the schema URL is not a usable schema, else None."""
        from app.core.scope_guard import scoped_get, ScopeEscapeError
        from app.core.engagement import request_headers
        try:
            r = scoped_get(schema_url, timeout=15, headers=request_headers() or None)
        except ScopeEscapeError as e:
            return {"error": f"scope-escape blocked fetching schema: {e}"}
        except Exception as e:
            return {"error": f"could not fetch schema: {e}"}
        ctype = r.headers.get("content-type", "").lower()
        text = (r.text or "").lstrip()
        looks_json = text.startswith("{") or text.startswith("[")
        looks_yaml = text.startswith("openapi:") or text.startswith("swagger:")
        if "html" in ctype or (not looks_json and not looks_yaml):
            return {"error": "no usable OpenAPI schema at URL (served HTML/UI, not a schema); "
                             "skip Schemathesis for this target"}
        return None

    @staticmethod
    def _parse(out: str, schema_url: str) -> List[Dict]:
        """Schemathesis CLI is human-readable; extract FAILED checks as findings.

        Lines of interest look like:
            1. Received a response with 5xx status: 500
            ... [500] Internal Server Error: `GET /api/foo`
        We capture each FAILED check block's title + the operation it occurred on.
        """
        findings: List[Dict] = []
        if not out.strip():
            return findings
        # Each failure section starts with a check name and references an operation.
        op_re = re.compile(r"`?([A-Z]+)\s+(/[^`\s]+)`?")
        current_fail = None
        for line in out.splitlines():
            s = line.strip()
            low = s.lower()
            if low.startswith("falsifying example") or "assertionerror" in low \
                    or low.startswith("- ") and "failed" in low:
                current_fail = s
            if "server error" in low or "status: 5" in low or "received a response with" in low \
                    or "undocumented" in low or "malformed" in low or "schema violation" in low:
                m = op_re.search(s)
                method, path = (m.group(1), m.group(2)) if m else ("", "")
                name = s[:200]
                findings.append({
                    "tool": "schemathesis", "name": name,
                    "method": method, "path": path, "url": schema_url,
                    "tags": ["api", "schemathesis",
                             "misconfig" if "undocumented" in low else "server-error"],
                    "message": current_fail or s,
                })
        return findings

"""
app/tools/whatweb_adapter.py

WhatWeb adapter (spec Module 2 recon — tech fingerprinting).

Primary engine: the `whatweb` CLI, invoked with scope enforcement and JSON output.
Fallback engine: a small built-in HTTP fingerprinter (Server / X-Powered-By /
cookies / a few body signatures). The fallback exists because some environments
ship a broken/partial whatweb package (missing its Ruby lib dir); rather than the
whole recon step failing, we still return useful technology findings and flag
which engine produced them (`engine`: "whatweb" | "builtin").

Findings are returned in a shape compatible with classify() so they can flow into
CandidateFinding. A detected version string tags the finding ["outdated-software"]
candidate (A06) only as a hypothesis — version freshness is not asserted here.
"""

import json
import re
import shutil
import subprocess
from typing import List, Dict

from app.core.scope_guard import ScopeGuard

WHATWEB_BIN = "whatweb"

# Built-in fallback signatures: header/cookie/body hints -> (technology, tags).
_HEADER_SIGS = {
    "server": ("server", ["recon", "fingerprint"]),
    "x-powered-by": ("x-powered-by", ["recon", "fingerprint"]),
    "x-aspnet-version": ("asp.net", ["recon", "fingerprint", "outdated-software"]),
    "x-generator": ("generator", ["recon", "fingerprint"]),
}
_BODY_SIGS = [
    (re.compile(r"ng-version=\"([^\"]+)\"", re.I), "Angular"),
    (re.compile(r"__NEXT_DATA__", re.I), "Next.js"),
    (re.compile(r"wp-content|wp-includes", re.I), "WordPress"),
    (re.compile(r"<meta[^>]+generator[^>]+content=\"([^\"]+)\"", re.I), "meta-generator"),
    (re.compile(r"X-Juice-Shop|OWASP Juice Shop", re.I), "OWASP Juice Shop"),
]


class WhatWebAdapter:
    def __init__(self, scope_guard: ScopeGuard, timeout: int = 60):
        self.scope_guard = scope_guard
        self.timeout = timeout

    def execute(self, target: str) -> List[Dict]:
        self.scope_guard.validate_or_raise(target)
        findings = self._run_whatweb(target)
        if findings is not None:
            return findings
        # whatweb unusable -> built-in fingerprinter
        return self._builtin_fingerprint(target)

    # -- primary engine ---------------------------------------------------
    def _run_whatweb(self, target: str):
        """Return a findings list, or None if the whatweb CLI is unusable."""
        if shutil.which(WHATWEB_BIN) is None:
            return None
        cmd = [WHATWEB_BIN, "--quiet", "--no-errors", "--log-json=-", "-a", "1", target]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True,
                                 timeout=self.timeout, check=False)
        except subprocess.TimeoutExpired:
            return [{"error": "whatweb timeout"}]
        except FileNotFoundError:
            return None
        # A broken install exits non-zero with a Ruby LoadError and no JSON.
        if "LoadError" in res.stderr or "cannot load such file" in res.stderr:
            return None
        out = (res.stdout or "").strip()
        if not out:
            return None if res.returncode != 0 else []
        return self._parse_whatweb_json(out, target)

    @staticmethod
    def _parse_whatweb_json(out: str, target: str) -> List[Dict]:
        findings: List[Dict] = []
        # whatweb --log-json=- emits one JSON object per target (sometimes an array).
        docs = []
        try:
            parsed = json.loads(out)
            docs = parsed if isinstance(parsed, list) else [parsed]
        except json.JSONDecodeError:
            for line in out.splitlines():
                line = line.strip().rstrip(",")
                if not line.startswith("{"):
                    continue
                try:
                    docs.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        for doc in docs:
            if not isinstance(doc, dict):
                continue
            url = doc.get("target", target)
            plugins = doc.get("plugins", {})
            for name, meta in (plugins.items() if isinstance(plugins, dict) else []):
                version = ""
                if isinstance(meta, dict):
                    v = meta.get("version")
                    version = ", ".join(v) if isinstance(v, list) else (v or "")
                tags = ["recon", "fingerprint"]
                if version:
                    tags.append("outdated-software")  # hypothesis only; A06 candidate
                findings.append({
                    "tool": "whatweb", "engine": "whatweb", "url": url,
                    "name": name, "version": version,
                    "message": f"{name}{(' ' + version) if version else ''}",
                    "tags": tags,
                })
        return findings

    # -- fallback engine --------------------------------------------------
    def _builtin_fingerprint(self, target: str) -> List[Dict]:
        from app.core.scope_guard import scoped_get, ScopeEscapeError
        from app.core.engagement import request_headers
        findings: List[Dict] = []
        headers = {"User-Agent": "attack-chain-orchestrator/whatweb-builtin",
                   **request_headers()}
        try:
            r = scoped_get(target, timeout=self.timeout, headers=headers)
        except ScopeEscapeError as e:
            return [{"error": f"scope-escape blocked: {e}"}]
        except Exception as e:
            return [{"error": f"builtin fingerprint failed: {e}"}]

        for hdr, (label, tags) in _HEADER_SIGS.items():
            val = r.headers.get(hdr)
            if val:
                findings.append({
                    "tool": "whatweb", "engine": "builtin", "url": target,
                    "name": label, "version": val,
                    "message": f"{hdr}: {val}", "tags": list(tags),
                })
        body = r.text[:200000] if r.text else ""
        for pattern, label in _BODY_SIGS:
            m = pattern.search(body)
            if m:
                version = m.group(1) if m.groups() else ""
                findings.append({
                    "tool": "whatweb", "engine": "builtin", "url": target,
                    "name": label, "version": version,
                    "message": f"{label}{(' ' + version) if version else ''} (body signature)",
                    "tags": ["recon", "fingerprint"],
                })
        if not findings:
            findings.append({
                "tool": "whatweb", "engine": "builtin", "url": target,
                "name": "HTTP", "version": "",
                "message": f"HTTP {r.status_code}; no distinctive technology signatures",
                "tags": ["recon", "fingerprint"],
            })
        return findings

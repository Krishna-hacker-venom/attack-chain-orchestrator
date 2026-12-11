"""
app/tools/katana_adapter.py

Katana (ProjectDiscovery) crawler adapter — recon-phase endpoint discovery, run in
the sandboxed DockerSandbox pattern. Emits discovered URLs/endpoints as findings.
Honours the engagement rate-limit cap.
"""

import json
from typing import List, Dict

from app.core.scope_guard import ScopeGuard
from app.core.docker_sandbox import DockerSandbox
from app.core.config import settings


class KatanaAdapter:
    def __init__(self, scope_guard: ScopeGuard):
        self.scope_guard = scope_guard
        self.sandbox = DockerSandbox(
            image="projectdiscovery/katana:latest", network="host",
            mem_limit="512m", timeout=180,
        )

    def execute(self, target: str, depth: int = 2) -> List[Dict]:
        self.scope_guard.validate_or_raise(target)
        args = ["-u", target, "-jsonl", "-silent", "-d", str(depth),
                "-timeout", "10", "-no-color"]
        try:
            rps = int(settings.engagement_rps or 0)
        except (TypeError, ValueError):
            rps = 0
        if rps > 0:
            args += ["-rate-limit", str(rps)]
        # Crawl as the authenticated user (+ identification header) when configured,
        # so the crawler reaches post-login endpoints.
        from app.core.engagement import katana_flags
        args += katana_flags()
        result = self.sandbox.run(args)
        if not result["ok"] and not result["stdout"]:
            return [{"error": result["stderr"] or "katana sandbox failed"}]
        return self._parse(result["stdout"])

    @staticmethod
    def _parse(out: str) -> List[Dict]:
        seen, findings = set(), []
        for line in out.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                d = json.loads(line)
            except json.JSONDecodeError:
                continue
            req = d.get("request", {}) if isinstance(d.get("request"), dict) else {}
            url = req.get("endpoint") or d.get("endpoint") or d.get("url")
            if not url or url in seen:
                continue
            seen.add(url)
            findings.append({
                "tool": "katana", "url": url,
                "method": req.get("method", "GET"),
                "tags": ["recon", "endpoint"],
            })
        return findings

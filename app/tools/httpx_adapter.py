import json
import subprocess
from typing import List, Dict
from app.core.scope_guard import ScopeGuard
from app.core.engagement import httpx_flags

HTTPX_BIN = "/usr/local/bin/httpx"  # full path: Python ke httpx package se conflict nahi

class HttpxAdapter:
    def __init__(self, scope_guard: ScopeGuard):
        self.scope_guard = scope_guard

    def execute(self, target: str) -> List[Dict]:
        self.scope_guard.validate_or_raise(target)
        cmd = [HTTPX_BIN, "-u", target, "-json", "-silent", "-no-color",
               "-status-code", "-title", "-tech-detect", "-web-server", "-timeout", "10"] \
            + httpx_flags()
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=120, check=True)
        except subprocess.TimeoutExpired:
            return [{"error": "httpx timeout"}]
        except subprocess.CalledProcessError as e:
            return [{"error": f"httpx failed: {e.stderr}"}]
        except FileNotFoundError:
            return [{"error": "httpx not installed"}]
        return self._parse(result.stdout)

    def _parse(self, out: str) -> List[Dict]:
        findings = []
        for line in out.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                d = json.loads(line)
            except json.JSONDecodeError:
                continue
            findings.append({
                "url": d.get("url"),
                "status_code": d.get("status_code"),
                "title": d.get("title"),
                "webserver": d.get("webserver"),
                "tech": d.get("tech", []),
            })
        return findings

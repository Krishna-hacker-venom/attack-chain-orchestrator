import json
import subprocess
from typing import List, Dict
from app.core.scope_guard import ScopeGuard

SUBFINDER_BIN = "/usr/local/bin/subfinder"

class SubfinderAdapter:
    def __init__(self, scope_guard: ScopeGuard):
        self.scope_guard = scope_guard

    def execute(self, domain: str) -> List[Dict]:
        self.scope_guard.validate_or_raise(domain)
        cmd = [SUBFINDER_BIN, "-d", domain, "-silent", "-json", "-max-time", "2"]
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=180, check=True)
        except subprocess.TimeoutExpired:
            return [{"error": "subfinder timeout"}]
        except subprocess.CalledProcessError as e:
            return [{"error": f"subfinder failed: {e.stderr}"}]
        except FileNotFoundError:
            return [{"error": "subfinder not installed"}]

        findings, seen = [], set()
        for line in result.stdout.splitlines():
            try:
                host = json.loads(line).get("host")
            except json.JSONDecodeError:
                continue
            if not host or host in seen:
                continue
            seen.add(host)
            # Discovered subdomain scope ke andar hai ya nahi: flag karo, scan mat karo
            try:
                self.scope_guard.validate_or_raise(host)
                in_scope = True
            except Exception:
                in_scope = False
            findings.append({"host": host, "in_scope": in_scope})
        return findings

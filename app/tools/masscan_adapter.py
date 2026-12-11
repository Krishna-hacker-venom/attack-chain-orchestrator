"""
app/tools/masscan_adapter.py

Masscan adapter (spec Module 2 recon — fast port sweep). Thin subprocess wrapper
around the local `masscan` binary, scope-enforced, with a conservative default
rate so an authorized sweep stays polite.

Privilege note: masscan uses its own TCP/IP stack over raw sockets, so it needs
CAP_NET_RAW (root, or `setcap cap_net_raw,cap_net_admin+eip $(command -v masscan)`).
When that capability is missing it fails with "permission denied"; this adapter
detects that and returns a clear, actionable error instead of a stack trace, so
the pipeline degrades gracefully (nmap remains the privileged-free alternative).
"""

import json
import shutil
import subprocess
import tempfile
import os
from typing import List, Dict

from app.core.scope_guard import ScopeGuard
from app.core.config import settings

MASSCAN_BIN = "masscan"


class MasscanAdapter:
    def __init__(self, scope_guard: ScopeGuard, timeout: int = 180):
        self.scope_guard = scope_guard
        self.timeout = timeout

    def execute(self, target: str, ports: str = "1-1000", rate: int = 1000) -> List[Dict]:
        self.scope_guard.validate_or_raise(target)
        if shutil.which(MASSCAN_BIN) is None:
            return [{"error": "masscan not installed"}]

        # Honour an engagement rate cap if it is lower than the requested rate.
        try:
            cap = int(settings.engagement_rps or 0)
        except (TypeError, ValueError):
            cap = 0
        if cap > 0:
            rate = min(rate, max(1, cap * 10))  # rps cap is per-request; masscan rate is pps

        with tempfile.TemporaryDirectory() as tmp:
            out_path = os.path.join(tmp, "masscan.json")
            cmd = [MASSCAN_BIN, target, "-p", ports, "--rate", str(rate),
                   "-oJ", out_path, "--wait", "0"]
            try:
                res = subprocess.run(cmd, capture_output=True, text=True,
                                     timeout=self.timeout, check=False)
            except subprocess.TimeoutExpired:
                return [{"error": "masscan timeout"}]
            except FileNotFoundError:
                return [{"error": "masscan not installed"}]

            stderr = (res.stderr or "")
            if "permission denied" in stderr.lower() or "need to sudo" in stderr.lower():
                return [{"error": "masscan needs CAP_NET_RAW (run as root, or: "
                                  "setcap cap_net_raw,cap_net_admin+eip $(command -v masscan))"}]
            try:
                with open(out_path) as f:
                    raw = f.read().strip()
            except FileNotFoundError:
                if res.returncode != 0:
                    return [{"error": f"masscan failed: {stderr.strip()[:300] or 'no output'}"}]
                raw = ""
            return self._parse(raw, target)

    @staticmethod
    def _parse(raw: str, target: str) -> List[Dict]:
        if not raw:
            return []
        # masscan -oJ emits a JSON array (sometimes with a trailing comma / blank lines).
        try:
            docs = json.loads(raw)
        except json.JSONDecodeError:
            docs = []
            for line in raw.splitlines():
                line = line.strip().rstrip(",")
                if line.startswith("{") and line.endswith("}"):
                    try:
                        docs.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
        findings: List[Dict] = []
        for d in docs:
            if not isinstance(d, dict):
                continue
            ip = d.get("ip", target)
            for p in d.get("ports", []):
                if not isinstance(p, dict):
                    continue
                if p.get("status") and p.get("status") != "open":
                    continue
                findings.append({
                    "tool": "masscan", "host": ip,
                    "port": p.get("port"), "protocol": p.get("proto", "tcp"),
                    "service": p.get("service", {}).get("name", "unknown")
                    if isinstance(p.get("service"), dict) else "unknown",
                    "tags": ["recon", "open-port"],
                })
        return findings

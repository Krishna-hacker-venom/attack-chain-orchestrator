"""
app/tools/wafw00f_adapter.py

wafw00f adapter — industry-standard WAF *fingerprinting* (spec Module 6, detection
side). wafw00f knows 150+ WAF/CDN products and is far more thorough than the
built-in signature list in app/services/waf.py. Detection only: it sends a handful
of probe requests and fingerprints the response; it never exploits or bypasses.

Runs the `wafw00f` CLI (installed in the venv) via subprocess with JSON output.
Scope is enforced by the caller (and re-checked here).
"""

import json
import os
import shutil
import subprocess
import tempfile
from typing import Dict

from app.core.scope_guard import ScopeGuard

WAFW00F_BIN = "wafw00f"


class Wafw00fAdapter:
    def __init__(self, scope_guard: ScopeGuard, timeout: int = 60):
        self.scope_guard = scope_guard
        self.timeout = timeout

    def execute(self, target: str) -> Dict:
        self.scope_guard.validate_or_raise(target)
        binpath = shutil.which(WAFW00F_BIN)
        if binpath is None:
            return {"ok": False, "detected": [], "error": "wafw00f not installed"}

        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "waf.json")
            # -a = run all plugins (don't stop at first match); -f json = machine output.
            cmd = [binpath, target, "-a", "-f", "json", "-o", out]
            try:
                res = subprocess.run(cmd, capture_output=True, text=True,
                                     timeout=self.timeout, check=False)
            except subprocess.TimeoutExpired:
                return {"ok": False, "detected": [], "error": "wafw00f timeout"}
            except FileNotFoundError:
                return {"ok": False, "detected": [], "error": "wafw00f not installed"}

            try:
                with open(out) as f:
                    raw = json.load(f)
            except (FileNotFoundError, json.JSONDecodeError):
                return {"ok": False, "detected": [],
                        "error": f"wafw00f produced no parseable output "
                                 f"(rc={res.returncode}): {res.stderr.strip()[:200]}"}

        detected = []
        for row in (raw if isinstance(raw, list) else [raw]):
            if isinstance(row, dict) and row.get("detected"):
                name = row.get("firewall") or "unknown"
                mfr = row.get("manufacturer")
                label = f"{name} ({mfr})" if mfr and mfr not in ("None", name) else name
                detected.append({
                    "waf": label,
                    "manufacturer": mfr,
                    "trigger_url": row.get("trigger_url"),
                })
        return {"ok": True, "detected": detected, "raw": raw}

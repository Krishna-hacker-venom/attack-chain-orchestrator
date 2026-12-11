"""
app/tools/xsstrike_adapter.py

XSStrike adapter (spec Module — exploitation tier, DETECTION use). XSStrike is an
intelligent XSS scanner that generates context-aware, WAF-evading payloads and
reports which reflect/fire. We run it in a bounded, scope-enforced, detection
capacity: it confirms whether reflected XSS is possible and prints the evading
vector — it does not weaponize beyond that, matching the platform's HYPOTHESIS
contract.

Runs the cloned XSStrike (`~/XSStrike/xsstrike.py`, path configurable) with the
venv interpreter, DOM scan skipped and bounded timeouts. Console output (ANSI
stripped) is parsed for: WAF status/name, reflections, and the generated vectors.
"""

import os
import re
import subprocess
import sys
from typing import Dict, List

from app.core.scope_guard import ScopeGuard

XSSTRIKE_PATH = os.environ.get("XSSTRIKE_PATH", os.path.expanduser("~/XSStrike/xsstrike.py"))
_ANSI = re.compile(r"\x1b\[[0-9;]*m")


class XsstrikeAdapter:
    def __init__(self, scope_guard: ScopeGuard, timeout: int = 180):
        self.scope_guard = scope_guard
        self.timeout = timeout

    def execute(self, target: str, post_data: str | None = None,
                level: int = 6) -> Dict:
        """Run XSStrike against a single parameterized URL (or POST body).
        Returns {ok, waf, vulnerable, reflections, vectors[], error}."""
        self.scope_guard.validate_or_raise(target)
        if not os.path.isfile(XSSTRIKE_PATH):
            return {"ok": False, "error": f"XSStrike not found at {XSSTRIKE_PATH}"}

        # No --skip: XSStrike stops at the FIRST confirmed (efficiency-100) vector
        # (~1-2s) instead of grinding all ~3072 payloads. With stdin closed it then
        # EOFs on the "continue scanning?" prompt and exits — harmless, because the
        # confirmed vector is already printed to stdout, which we capture and parse.
        cmd = [sys.executable, XSSTRIKE_PATH, "-u", target,
               "--skip-dom", "--timeout", "10", "-l", str(level)]
        # Honour the engagement rate cap: XSStrike `-d` is an inter-request delay (s).
        try:
            from app.core.config import settings as _s
            rps = int(_s.engagement_rps or 0)
            if rps > 0:
                cmd += ["-d", str(round(1.0 / rps, 3))]
        except Exception:
            pass
        # Identification + authenticated-session headers (if configured), so XSStrike
        # tests as the logged-in user and carries the program's identity header.
        try:
            from app.core.engagement import xsstrike_flags
            cmd += xsstrike_flags()
        except Exception:
            pass
        if post_data:
            cmd += ["--data", post_data]
        try:
            res = subprocess.run(cmd, capture_output=True, text=True,
                                 timeout=self.timeout, check=False,
                                 stdin=subprocess.DEVNULL,
                                 cwd=os.path.dirname(XSSTRIKE_PATH))
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": "xsstrike timeout"}
        except FileNotFoundError:
            return {"ok": False, "error": "python/xsstrike not available"}

        out = _ANSI.sub("", (res.stdout or "") + "\n" + (res.stderr or ""))
        return self._parse(out, target)

    @staticmethod
    def _parse(out: str, target: str) -> Dict:
        waf_status, waf_name = None, None
        reflections = None
        vectors: List[str] = []
        vulnerable = False
        efficiency, confidence = None, None
        last_payload = None  # associate each [+] Payload: with its following [!] Efficiency:

        for raw in out.splitlines():
            line = _ANSI.sub("", raw).strip()
            low = line.lower()
            if "waf status" in low:
                waf_status = line.split(":", 1)[-1].strip()
            elif "waf detected" in low or ("waf" in low and "identified" in low):
                waf_name = line.split(":", 1)[-1].strip()
            elif "reflections found" in low:
                m = re.search(r"(\d+)", line)
                reflections = int(m.group(1)) if m else None
            elif low.startswith("[+] payload:") or "] payload:" in low:
                last_payload = line.split("Payload:", 1)[-1].strip() if "Payload:" in line \
                    else line.split(":", 1)[-1].strip()
            elif "efficiency" in low:
                m = re.search(r"(\d+)", line)
                eff = int(m.group(1)) if m else None
                efficiency = eff if efficiency is None else max(efficiency, eff or 0)
                # An efficiency-100 payload is a confirmed working (WAF-evading) vector.
                if eff is not None and eff >= 90 and last_payload:
                    vectors.append(last_payload[:500])
                    vulnerable = True
                    last_payload = None
            elif "confidence" in low:
                m = re.search(r"(\d+)", line)
                confidence = int(m.group(1)) if m else None
            elif "vulnerable" in low and "webpage" in low:
                vulnerable = True

        # Dedup vectors preserving order.
        seen, uniq = set(), []
        for v in vectors:
            if v not in seen:
                seen.add(v)
                uniq.append(v)

        return {
            "ok": True,
            "target": target,
            "waf": {"status": waf_status, "name": waf_name},
            "vulnerable": vulnerable,
            "reflections": reflections,
            "efficiency": efficiency,
            "confidence": confidence,
            "vectors": uniq,
            "note": "Detection: vectors are WAF-evading XSS payloads that XSStrike found "
                    "to reflect/fire. Hypothesis pending human validation; authorized scope only.",
        }

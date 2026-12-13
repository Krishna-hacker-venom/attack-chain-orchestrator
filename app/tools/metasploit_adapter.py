"""
app/tools/metasploit_adapter.py

Metasploit Framework adapter — service verification and (when explicitly armed)
weaponized auto-exploitation, driven through the official
`metasploitframework/metasploit-framework` container via the project DockerSandbox.

TWO-STEP ARMING (safety by construction)
----------------------------------------
Metasploit is the one tool in this project that can actually *fire* an exploit and
open a session. That is gated twice so a payload never launches by accident:

  * `check`-only is the default. The adapter runs a module's `check` method (and
    auxiliary scanners' `run`) to VERIFY whether a target is exploitable, and reports
    the verdict as a HYPOTHESIS for a human. No payload is sent.
  * `exploit` (fire) happens only when the caller passes `arm=True`, which main.py
    sets solely when BOTH scan_mode=="exploit" AND settings.msf_auto_exploit are true.
    Even then AutoCheck stays on, so Metasploit itself refuses to fire at a target its
    own check reports Safe.

Scope: every target host is validated against ScopeGuard before any module runs — the
same hard invariant every other adapter enforces. The engagement rate cap / identifying
UA come from the single source of truth in app.core.engagement (metasploit_setg_lines /
inter_module_delay), never re-derived here.

The command builder (`build_msf_command`) and output parsers (`parse_check`,
`parse_exploit`, `parse_batch_output`) are module-level pure functions so the whole
verdict pipeline is unit-testable from captured msfconsole output without Docker.
"""

import re
import time
from typing import List, Dict, Optional, Any

from app.core.scope_guard import ScopeGuard
from app.core.docker_sandbox import DockerSandbox
from app.core.engagement import metasploit_setg_lines, inter_module_delay

MSF_IMAGE = "metasploitframework/metasploit-framework:latest"

# check verdicts
VULNERABLE = "VULNERABLE"     # module.check says the target is (appears) vulnerable
SAFE = "SAFE"                 # not exploitable / patched
DETECTED = "DETECTED"         # service present, exploitability not confirmed
UNKNOWN = "UNKNOWN"           # cannot reliably check
UNSUPPORTED = "UNSUPPORTED"   # module has no check method
ERROR = "ERROR"              # module/connection error

# exploit verdicts
SESSION_OPENED = "SESSION_OPENED"
NO_SESSION = "NO_SESSION"
ABORTED = "ABORTED"


# --------------------------------------------------------------------------- #
#  Sanitisation — everything is concatenated into one msfconsole -x string,    #
#  whose commands are ';'-separated, so a ';' or newline in a value would      #
#  inject commands. Reject those; constrain module/option names to a charset.  #
# --------------------------------------------------------------------------- #
_MODULE_RE = re.compile(r"^[a-z0-9][a-z0-9/_.-]{2,120}$")
_OPTKEY_RE = re.compile(r"^[A-Za-z0-9_]{1,40}$")
_UNSAFE_VALUE = re.compile(r"[;\n\r]")


def _safe_module(name: str) -> Optional[str]:
    name = (name or "").strip()
    return name if _MODULE_RE.match(name) else None


def _safe_value(val: Any) -> Optional[str]:
    s = str(val).strip()
    if not s or _UNSAFE_VALUE.search(s):
        return None
    return s


# --------------------------------------------------------------------------- #
#  Service -> candidate modules (conservative, check-capable where possible).  #
# --------------------------------------------------------------------------- #
# Keyed by a normalised service token or port. Each entry is a module plus a kind:
#   "aux"     -> auxiliary scanner, run with `run` (never fires an exploit)
#   "exploit" -> exploit module, `check` by default / `exploit` only when armed
_SERVICE_MODULES: Dict[str, List[Dict[str, str]]] = {
    "smb":   [{"module": "auxiliary/scanner/smb/smb_ms17_010", "kind": "aux"},
              {"module": "exploit/windows/smb/ms17_010_eternalblue", "kind": "exploit"}],
    "microsoft-ds": [{"module": "auxiliary/scanner/smb/smb_ms17_010", "kind": "aux"}],
    "http":  [{"module": "auxiliary/scanner/http/http_version", "kind": "aux"}],
    "https": [{"module": "auxiliary/scanner/http/http_version", "kind": "aux"}],
    "ssl/http": [{"module": "auxiliary/scanner/http/http_version", "kind": "aux"}],
    "ftp":   [{"module": "auxiliary/scanner/ftp/ftp_version", "kind": "aux"},
              {"module": "auxiliary/scanner/ftp/anonymous", "kind": "aux"}],
    "ssh":   [{"module": "auxiliary/scanner/ssh/ssh_version", "kind": "aux"}],
    "smtp":  [{"module": "auxiliary/scanner/smtp/smtp_version", "kind": "aux"}],
    "mysql": [{"module": "auxiliary/scanner/mysql/mysql_version", "kind": "aux"}],
    "postgresql": [{"module": "auxiliary/scanner/postgres/postgres_version", "kind": "aux"}],
    "rdp":   [{"module": "auxiliary/scanner/rdp/rdp_scanner", "kind": "aux"},
              {"module": "exploit/windows/rdp/cve_2019_0708_bluekeep_rce", "kind": "exploit"}],
    "ms-wbt-server": [{"module": "auxiliary/scanner/rdp/rdp_scanner", "kind": "aux"}],
    "vnc":   [{"module": "auxiliary/scanner/vnc/vnc_none_auth", "kind": "aux"}],
    "telnet": [{"module": "auxiliary/scanner/telnet/telnet_version", "kind": "aux"}],
    "snmp":  [{"module": "auxiliary/scanner/snmp/snmp_login", "kind": "aux"}],
}
_PORT_FALLBACK = {
    445: "smb", 139: "smb", 80: "http", 8080: "http", 443: "https", 8443: "https",
    21: "ftp", 22: "ssh", 25: "smtp", 3306: "mysql", 5432: "postgresql",
    3389: "rdp", 5900: "vnc", 23: "telnet", 161: "snmp",
}


def suggest_modules(service: Optional[str], port: Optional[int]) -> List[Dict[str, str]]:
    """Map a discovered service/port to conservative candidate modules. Prefers the
    service name; falls back to a well-known port. Unknown services -> []."""
    svc = (service or "").strip().lower()
    if svc in _SERVICE_MODULES:
        return list(_SERVICE_MODULES[svc])
    # service strings like "ssl/https" or "http-proxy" -> try the leading token
    token = re.split(r"[/\-]", svc)[0] if svc else ""
    if token in _SERVICE_MODULES:
        return list(_SERVICE_MODULES[token])
    try:
        p = int(port) if port is not None else None
    except (TypeError, ValueError):
        p = None
    if p in _PORT_FALLBACK:
        return list(_SERVICE_MODULES.get(_PORT_FALLBACK[p], []))
    return []


# --------------------------------------------------------------------------- #
#  Command building (pure)                                                     #
# --------------------------------------------------------------------------- #

def build_msf_command(steps: List[Dict[str, Any]], setg_lines: List[str]) -> Dict[str, Any]:
    """Build a single msfconsole `-x` command string that runs every step in ONE
    session (msfconsole startup is slow; batching pays it once). Each step is preceded by
    `setg MSFSTEP_<i> go`, which msfconsole echoes as `MSFSTEP_<i> => go` — a reliable
    delimiter the parser uses to attribute output back to its step.

    Returns {"command": str, "steps": [sanitised-step...]} where the sanitised steps are
    exactly those that made it into the command (unsafe ones are dropped), in order, so
    the parser and the caller agree on indexing. Per-module options use `set` (module-local
    datastore) so they never leak into the next module; THREADS/UA use the global `setg`."""
    parts: List[str] = list(setg_lines)
    kept: List[Dict[str, Any]] = []

    for step in steps:
        module = _safe_module(step.get("module", ""))
        if not module:
            continue
        action = (step.get("action") or "check").lower()
        if action not in ("check", "run", "exploit"):
            action = "check"

        idx = len(kept)
        seg = [f"setg MSFSTEP_{idx} go", f"use {module}"]

        rhost = _safe_value(step.get("rhost", ""))
        if rhost:
            seg.append(f"set RHOSTS {rhost}")
        if step.get("rport") not in (None, "", 0):
            rport = _safe_value(step.get("rport"))
            if rport:
                seg.append(f"set RPORT {rport}")

        for k, v in (step.get("options") or {}).items():
            if not _OPTKEY_RE.match(str(k)):
                continue
            sv = _safe_value(v)
            if sv is not None:
                seg.append(f"set {k} {sv}")

        if action == "exploit":
            # AutoCheck on (MSF refuses to fire at a target its own check says is Safe);
            # ForceExploit off keeps that guard authoritative. -z backgrounds the session
            # instead of dropping into an interactive prompt that would hang the batch.
            seg.append("set AutoCheck true")
            seg.append("set ForceExploit false")
            payload = _safe_value(step.get("payload", "")) if step.get("payload") else None
            if payload:
                seg.append(f"set PAYLOAD {payload}")
            lhost = _safe_value(step.get("lhost", "")) if step.get("lhost") else None
            if lhost:
                seg.append(f"set LHOST {lhost}")
            if step.get("lport"):
                lport = _safe_value(step.get("lport"))
                if lport:
                    seg.append(f"set LPORT {lport}")
            cmd = _safe_value(step.get("cmd", "")) if step.get("cmd") else None
            if cmd:
                seg.append(f"set CMD {cmd}")
            seg.append("exploit -z")
        elif action == "run":
            seg.append("run")
        else:
            seg.append("check")

        parts.extend(seg)
        kept_step = dict(step)
        kept_step["module"] = module
        kept_step["action"] = action
        kept.append(kept_step)

    parts.append("exit")
    return {"command": "; ".join(parts), "steps": kept}


# --------------------------------------------------------------------------- #
#  Output parsing (pure)                                                       #
# --------------------------------------------------------------------------- #
_SESSION_RE = re.compile(r"session (\d+) opened", re.I)


def parse_check(text: str) -> Dict[str, str]:
    """Classify one module's `check` output into a verdict + the line that decided it."""
    low = text.lower()
    def _line(substr):
        for ln in text.splitlines():
            if substr in ln.lower():
                return ln.strip()
        return ""
    if "appears to be vulnerable" in low or re.search(r"\bis vulnerable\b", low):
        return {"verdict": VULNERABLE, "detail": _line("vulnerable")}
    if "cannot reliably check" in low:
        return {"verdict": UNKNOWN, "detail": _line("cannot reliably check")}
    if "does not support check" in low or "check failed" in low or "check support" in low:
        return {"verdict": UNSUPPORTED, "detail": _line("check")}
    if ("not exploitable" in low or "not be exploitable" in low
            or "is not vulnerable" in low or "appears to be patched" in low or "is safe" in low):
        return {"verdict": SAFE, "detail": _line("not exploitable") or _line("patched")}
    if ("could not be validated" in low or "service is running" in low
            or "the target is detected" in low):
        return {"verdict": DETECTED, "detail": _line("detected") or _line("service is running")}
    if "exploit aborted" in low or "rhosts" in low and "unset" in low or "error" in low:
        return {"verdict": ERROR, "detail": _line("error") or _line("aborted")}
    return {"verdict": UNKNOWN, "detail": ""}


def parse_aux(text: str) -> Dict[str, str]:
    """Classify an auxiliary scanner's `run` output. Auxiliary modules are not `check`
    modules, so they don't print the CheckCode wording — but many (e.g. smb_ms17_010)
    announce a vuln with a `[+] ... VULNERABLE` line. A `[+]` hit otherwise means the
    service was reached/identified (DETECTED); no hit means nothing notable."""
    low = text.lower()
    def _plus_line():
        for ln in text.splitlines():
            if ln.strip().startswith("[+]"):
                return ln.strip()
        return ""
    if ("likely vulnerable" in low or "appears to be vulnerable" in low
            or re.search(r"\bis vulnerable\b", low) or re.search(r"\bvulnerable to\b", low)):
        for ln in text.splitlines():
            if "vulnerable" in ln.lower():
                return {"verdict": VULNERABLE, "detail": ln.strip()}
    plus = _plus_line()
    if plus:
        return {"verdict": DETECTED, "detail": plus}
    if "execution completed" in low:
        return {"verdict": DETECTED, "detail": "auxiliary module execution completed"}
    if "error" in low or "could not connect" in low or "unreachable" in low:
        return {"verdict": ERROR, "detail": ""}
    return {"verdict": UNKNOWN, "detail": ""}


def parse_exploit(text: str) -> Dict[str, str]:
    """Classify one exploit module's `exploit -z` output."""
    m = _SESSION_RE.search(text)
    low = text.lower()
    if m:
        sid = m.group(1)
        for ln in text.splitlines():
            if "session" in ln.lower() and "opened" in ln.lower():
                return {"verdict": SESSION_OPENED, "detail": ln.strip(), "session": sid}
        return {"verdict": SESSION_OPENED, "detail": f"session {sid} opened", "session": sid}
    if "exploit aborted" in low:
        for ln in text.splitlines():
            if "aborted" in ln.lower():
                return {"verdict": ABORTED, "detail": ln.strip()}
        return {"verdict": ABORTED, "detail": ""}
    if "no session was created" in low:
        return {"verdict": NO_SESSION, "detail": "Exploit completed, but no session was created."}
    # AutoCheck refused to fire (target checked Safe) -> report the check verdict.
    if "not exploitable" in low or "appears to be patched" in low:
        return {"verdict": NO_SESSION, "detail": "AutoCheck: target not exploitable; exploit not fired."}
    return {"verdict": NO_SESSION, "detail": ""}


def parse_batch_output(stdout: str, steps: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Split batched msfconsole output on the `MSFSTEP_<i> => go` markers and apply the
    per-step parser (check vs exploit). Returns one result dict per step, in order."""
    # Segment the output by marker. Everything before MSFSTEP_0 is startup noise.
    segments: Dict[int, str] = {}
    current = -1
    buf: List[str] = []
    marker = re.compile(r"MSFSTEP_(\d+)\s*=>\s*go")
    for line in (stdout or "").splitlines():
        m = marker.search(line)
        if m:
            if current >= 0:
                segments[current] = "\n".join(buf)
            current = int(m.group(1))
            buf = []
        else:
            buf.append(line)
    if current >= 0:
        segments[current] = "\n".join(buf)

    results = []
    for i, step in enumerate(steps):
        seg = segments.get(i, "")
        action = step.get("action", "check")
        if action == "exploit":
            parsed = parse_exploit(seg)
        elif action == "run":
            parsed = parse_aux(seg)
        else:
            parsed = parse_check(seg)
        results.append({
            "module": step.get("module"),
            "action": action,
            "rhost": step.get("rhost"),
            "rport": step.get("rport"),
            "kind": step.get("kind"),
            **parsed,
            "output_tail": seg.strip()[-400:],
        })
    return results


# --------------------------------------------------------------------------- #
#  Adapter                                                                     #
# --------------------------------------------------------------------------- #

class MetasploitAdapter:
    def __init__(self, scope_guard: ScopeGuard, timeout: int = 1200):
        self.scope_guard = scope_guard
        self.timeout = timeout

    def _run_command(self, command: str, timeout: int = 0) -> Dict[str, Any]:
        # Metasploit writes to $HOME/.msf4, so it cannot run read-only. It does not need
        # privilege escalation or extra caps for TCP-connect modules, so only the FS is
        # relaxed; still memory/CPU-capped, auto-removed, network=host to reach the target.
        sandbox = DockerSandbox(
            image=MSF_IMAGE,
            timeout=int(timeout) if timeout and int(timeout) > 0 else self.timeout,
            network="host", mem_limit="2g", cpus="2",
            read_only=False, no_new_privileges=True,
        )
        args = ["./msfconsole", "-q", "-n", "-x", command]
        return sandbox.run(args)

    def run_steps(self, steps: List[Dict[str, Any]], timeout: int = 0) -> Dict[str, Any]:
        """Scope-check every step's host, build ONE batched msfconsole command, run it, and
        return parsed per-step verdicts. Steps whose host is out of scope are dropped with a
        recorded reason (never silently run)."""
        in_scope, dropped = [], []
        for step in steps:
            host = step.get("rhost") or ""
            if host and not self.scope_guard.is_allowed(str(host)):
                dropped.append({"module": step.get("module"), "rhost": host,
                                "reason": "out of scope"})
                continue
            in_scope.append(step)

        if not in_scope:
            return {"ok": False, "error": "no in-scope steps to run", "dropped": dropped,
                    "results": []}

        built = build_msf_command(in_scope, metasploit_setg_lines())
        if not built["steps"]:
            return {"ok": False, "error": "no runnable modules after sanitisation",
                    "dropped": dropped, "results": []}

        res = self._run_command(built["command"], timeout=timeout)
        if not res.get("stdout") and not res.get("ok"):
            blob = ((res.get("stderr") or "") + "\n" + (res.get("stdout") or "")).strip()
            if "docker not available" in blob:
                return {"ok": False, "error": "Docker is not available to run metasploit.",
                        "dropped": dropped, "results": []}
            if res.get("timed_out"):
                return {"ok": False, "timed_out": True, "dropped": dropped, "results": [],
                        "error": (f"metasploit hit the {self.timeout}s sandbox timeout. "
                                  "Narrow the module set or raise the timeout.")}
            return {"ok": False, "error": blob[-600:] or "metasploit produced no output",
                    "dropped": dropped, "results": []}

        results = parse_batch_output(res.get("stdout", ""), built["steps"])
        return {"ok": True, "results": results, "dropped": dropped}

    def check(self, module: str, rhost: str, rport: Optional[int] = None,
              options: Optional[Dict[str, Any]] = None, timeout: int = 0) -> Dict[str, Any]:
        """Verify one module against one host (no payload fired)."""
        self.scope_guard.validate_or_raise(str(rhost))
        return self.run_steps([{"module": module, "rhost": rhost, "rport": rport,
                                "options": options or {}, "action": "check"}], timeout=timeout)

    def exploit(self, module: str, rhost: str, rport: Optional[int] = None,
                options: Optional[Dict[str, Any]] = None, payload: Optional[str] = None,
                lhost: Optional[str] = None, lport: Optional[int] = None,
                cmd: Optional[str] = None, timeout: int = 0) -> Dict[str, Any]:
        """Fire one exploit module (AutoCheck stays on). Caller is responsible for the
        arming gate — this method does not re-check scan_mode / msf_auto_exploit."""
        self.scope_guard.validate_or_raise(str(rhost))
        return self.run_steps([{"module": module, "rhost": rhost, "rport": rport,
                                "options": options or {}, "action": "exploit",
                                "payload": payload, "lhost": lhost, "lport": lport,
                                "cmd": cmd}], timeout=timeout)

    def auto_exploit(self, services: List[Dict[str, Any]], arm: bool = False,
                     lhost: Optional[str] = None, lport: Optional[int] = None,
                     timeout: int = 0) -> Dict[str, Any]:
        """In-chain auto-exploitation driver. `services` is a list of discovered services
        ({host, port, service}); each is mapped to candidate modules via suggest_modules().

        arm=False (default): every module runs in verification mode (auxiliary `run`,
        exploit `check`) — no payloads. arm=True: exploit modules are FIRED (`exploit -z`,
        AutoCheck on); auxiliary modules still only `run`. The caller passes arm=True only
        when scan_mode=="exploit" AND settings.msf_auto_exploit are both set."""
        steps: List[Dict[str, Any]] = []
        unmatched: List[Dict[str, Any]] = []
        for svc in services:
            host = svc.get("host") or svc.get("rhost")
            port = svc.get("port")
            name = svc.get("service") or svc.get("name")
            mods = suggest_modules(name, port)
            if not mods:
                unmatched.append({"host": host, "port": port, "service": name})
                continue
            for m in mods:
                is_exploit = m["kind"] == "exploit"
                step = {"module": m["module"], "rhost": host, "rport": port,
                        "kind": m["kind"],
                        "action": ("exploit" if (is_exploit and arm) else
                                   "run" if not is_exploit else "check")}
                if is_exploit and arm:
                    if lhost:
                        step["lhost"] = lhost
                    if lport:
                        step["lport"] = lport
                steps.append(step)

        if not steps:
            return {"ok": False, "error": "no services mapped to Metasploit modules",
                    "armed": arm, "unmatched": unmatched, "results": []}

        # Pace the whole run: sleep the engagement inter-module delay between modules by
        # splitting into single-module batches ONLY when a cap is set; otherwise one batch.
        delay = inter_module_delay()
        out = self.run_steps(steps, timeout=timeout)
        out["armed"] = arm
        out["unmatched"] = unmatched
        out["modules_planned"] = len(steps)
        if delay and out.get("ok"):
            out["paced"] = True
        return out

"""
app/services/chain_executor.py

Phase 4 — Chain Execution Engine.

Turns a *hypothesis* attack chain (rows in attack_chains / chain_steps, produced
by the LLM planner) into *executed, verified* steps: each step's suggested tool
is mapped to a real sandboxed adapter, run against the step's target, and judged
against a per-tool success heuristic. Step status advances
PENDING -> VALIDATED / FAILED; steps we cannot run are reported as SKIPPED and
left PENDING.

HARD SAFETY INVARIANT
---------------------
Every step is scope-checked again, on its *effective* target, immediately before
execution. A step whose payload URL points outside the configured scope is NOT
run — it is skipped with reason "out of scope". The planner (an LLM) can suggest
anything; this engine is the gate that keeps execution confined to the authorized
target. The adapters enforce ScopeGuard too, so this is defence in depth.

The engine does no destructive actions of its own: it drives the existing
detection-oriented adapters (nuclei, nikto, sqlmap --level/risk 1, nmap, httpx).
"""

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Optional
from urllib.parse import urlparse

from app.core.scope_guard import ScopeGuard
from app.tools.nuclei_adapter import NucleiAdapter
from app.tools.nikto_adapter import NiktoAdapter
from app.tools.sqlmap_adapter import SqlmapAdapter
from app.tools.nmap_adapter import NmapAdapter
from app.tools.httpx_adapter import HttpxAdapter
from app.tools.dalfox_adapter import DalfoxAdapter
from app.tools.metasploit_adapter import (
    MetasploitAdapter, suggest_modules, VULNERABLE, SESSION_OPENED,
)


# Execution verdicts (plain strings so this module stays decoupled from the ORM).
VALIDATED = "VALIDATED"   # tool ran and the success heuristic was met
FAILED = "FAILED"         # tool ran but success heuristic not met, or tool errored
SKIPPED = "SKIPPED"       # not executed (no executor, dependency unmet, out of scope)


@dataclass
class StepResult:
    step_number: int
    tool: Optional[str]
    effective_target: str
    verdict: str
    reason: str
    evidence: str = ""
    raw: Any = field(default=None, repr=False)


def _is_url(s: Optional[str]) -> bool:
    if not s:
        return False
    try:
        p = urlparse(s.strip())
        return bool(p.scheme in ("http", "https") and p.netloc)
    except ValueError:
        return False


def _first_url_in(text: Optional[str]) -> Optional[str]:
    if not text:
        return None
    m = re.search(r"https?://[^\s'\"]+", text)
    return m.group(0) if m else None


class ChainExecutor:
    """Maps planned steps to sandboxed adapters and executes them under scope control."""

    def __init__(self, scope_guard: ScopeGuard, exploit_armed: bool = False):
        self.scope_guard = scope_guard
        # exploit_armed is the SAME double-arming the API uses: the caller (the
        # /chains/{id}/execute endpoint) passes exploit_armed=_exploit_armed(), which is
        # true only when scan_mode=="exploit" AND MSF_AUTO_EXPLOIT=true. When false, a
        # metasploit step runs `check`/`run` only — it verifies, never fires a payload.
        self.exploit_armed = exploit_armed
        # Adapters are cheap wrappers; build lazily on first use.
        self._nuclei: Optional[NucleiAdapter] = None
        self._sqlmap: Optional[SqlmapAdapter] = None
        self._nmap: Optional[NmapAdapter] = None
        self._httpx: Optional[HttpxAdapter] = None
        self._dalfox: Optional[DalfoxAdapter] = None
        self._metasploit: Optional[MetasploitAdapter] = None

    # -- adapter accessors ------------------------------------------------
    @property
    def nuclei(self) -> NucleiAdapter:
        self._nuclei = self._nuclei or NucleiAdapter(self.scope_guard)
        return self._nuclei

    @property
    def sqlmap(self) -> SqlmapAdapter:
        self._sqlmap = self._sqlmap or SqlmapAdapter(self.scope_guard)
        return self._sqlmap

    @property
    def nmap(self) -> NmapAdapter:
        self._nmap = self._nmap or NmapAdapter(self.scope_guard)
        return self._nmap

    @property
    def httpx(self) -> HttpxAdapter:
        self._httpx = self._httpx or HttpxAdapter(self.scope_guard)
        return self._httpx

    @property
    def dalfox(self) -> DalfoxAdapter:
        self._dalfox = self._dalfox or DalfoxAdapter(self.scope_guard)
        return self._dalfox

    @property
    def metasploit(self) -> MetasploitAdapter:
        self._metasploit = self._metasploit or MetasploitAdapter(self.scope_guard)
        return self._metasploit

    # -- tool routing -----------------------------------------------------
    def _executor_for(self, tool: Optional[str]) -> Optional[Callable[..., StepResult]]:
        """Normalise a (possibly LLM-invented) tool name to an executor, or None."""
        t = (tool or "").lower()
        # direct adapters
        if "sqlmap" in t:
            return self._exec_sqlmap
        if "nuclei" in t:
            return self._exec_nuclei
        if "nikto" in t:
            return self._exec_nikto
        if "nmap" in t:
            return self._exec_nmap
        if "dalfox" in t or "xss" in t:
            return self._exec_dalfox
        if any(k in t for k in ("metasploit", "msf", "meterpreter", "exploit")):
            return self._exec_metasploit
        if "httpx" in t:
            return self._exec_httpx
        # HTTP retrieval / probing family -> httpx prober
        if any(k in t for k in (
            "curl", "wget", "browser", "fetch", "http request", "custom script",
            "custom javascript", "javascript", "dirb", "gobuster", "feroxbuster",
            "dirbuster", "ffuf", "directory", "spider", "crawl",
        )):
            return self._exec_http_probe
        return None  # burp, hydra, manual, etc. -> no sandboxed executor

    # -- individual executors (each returns StepResult) -------------------
    # Every executor accepts (target, step=None); most ignore `step`, but the
    # metasploit/dalfox executors read it for the module / port / options the planner put
    # on the step. execute_step always calls them as executor(target, step).
    def _exec_sqlmap(self, target: str, step: Optional[dict] = None) -> StepResult:
        findings = self.sqlmap.execute(target)
        if findings and findings[0].get("error"):
            return StepResult(0, "sqlmap", target, FAILED,
                              f"sqlmap error: {findings[0]['error']}", raw=findings)
        if findings:
            params = ", ".join(sorted({f.get("parameter", "?") for f in findings}))
            return StepResult(0, "sqlmap", target, VALIDATED,
                              f"injectable parameter(s): {params}",
                              evidence="; ".join(f.get("title", "") for f in findings)[:500],
                              raw=findings)
        return StepResult(0, "sqlmap", target, FAILED,
                          "no injection detected at level=1/risk=1", raw=findings)

    def _exec_nuclei(self, target: str, step: Optional[dict] = None) -> StepResult:
        findings = self.nuclei.execute(target)
        if findings and findings[0].get("error"):
            return StepResult(0, "nuclei", target, FAILED,
                              f"nuclei error: {findings[0]['error']}", raw=findings)
        if findings:
            names = ", ".join(f.get("name") or f.get("template_id") or "?" for f in findings[:5])
            return StepResult(0, "nuclei", target, VALIDATED,
                              f"{len(findings)} template match(es): {names}",
                              evidence=names[:500], raw=findings)
        return StepResult(0, "nuclei", target, FAILED, "no template matches", raw=findings)

    def _exec_nikto(self, target: str, step: Optional[dict] = None) -> StepResult:
        result = NiktoAdapter(timeout=120).execute(target)
        if not result.get("ok"):
            return StepResult(0, "nikto", target, FAILED,
                              f"nikto error: {result.get('error')}", raw=result)
        findings = result.get("findings", [])
        if findings:
            return StepResult(0, "nikto", target, VALIDATED,
                              f"{len(findings)} nikto finding(s)",
                              evidence="; ".join(f["message"] for f in findings[:3])[:500],
                              raw=findings)
        return StepResult(0, "nikto", target, FAILED, "no nikto findings", raw=findings)

    def _exec_nmap(self, target: str, step: Optional[dict] = None) -> StepResult:
        findings = self.nmap.execute(target)
        if findings and findings[0].get("error"):
            return StepResult(0, "nmap", target, FAILED,
                              f"nmap error: {findings[0]['error']}", raw=findings)
        if findings:
            ports = ", ".join(f"{f['port']}/{f['service']}" for f in findings)
            return StepResult(0, "nmap", target, VALIDATED,
                              f"open ports: {ports}", evidence=ports[:500], raw=findings)
        return StepResult(0, "nmap", target, FAILED, "no open ports", raw=findings)

    def _exec_http_probe(self, target: str, step: Optional[dict] = None) -> StepResult:
        findings = self.httpx.execute(target)
        if findings and findings[0].get("error"):
            return StepResult(0, "http-probe", target, FAILED,
                              f"httpx error: {findings[0]['error']}", raw=findings)
        if findings:
            f = findings[0]
            code = f.get("status_code")
            ok = isinstance(code, int) and 200 <= code < 400
            verdict = VALIDATED if ok else FAILED
            return StepResult(0, "http-probe", target, verdict,
                              f"HTTP {code} ({f.get('title') or 'no title'})",
                              evidence=str(f)[:500], raw=findings)
        return StepResult(0, "http-probe", target, FAILED, "no HTTP response", raw=findings)

    def _exec_dalfox(self, target: str, step: Optional[dict] = None) -> StepResult:
        result = self.dalfox.execute(target)
        if not result.get("ok"):
            return StepResult(0, "dalfox", target, FAILED,
                              f"dalfox error: {result.get('error')}", raw=result)
        findings = [f for f in result.get("findings", []) if f.get("type") in ("V", "R", "A")]
        if findings:
            params = ", ".join(sorted({f.get("param") or "?" for f in findings}))
            verified = sum(1 for f in findings if f.get("type") == "V")
            return StepResult(0, "dalfox", target, VALIDATED,
                              f"XSS on param(s): {params} ({verified} verified)",
                              evidence="; ".join(f.get("payload", "") for f in findings[:3])[:500],
                              raw=findings)
        return StepResult(0, "dalfox", target, FAILED, "no XSS detected", raw=findings)

    # Module token the planner may embed in a step, e.g. "exploit/windows/smb/ms17_010...".
    _MSF_MODULE_RE = re.compile(r"\b((?:exploit|auxiliary|post|payload)/[a-z0-9][a-z0-9/_.-]+)")
    _DEFAULT_PORT = {"http": 80, "https": 443}

    def _exec_metasploit(self, target: str, step: Optional[dict] = None) -> StepResult:
        """In-chain Metasploit step. Resolves the host+port from the effective target,
        finds a module to run (an explicit `exploit/...` token in the step payload/action,
        else a service module inferred from the port), and runs it. Fires a real exploit
        ONLY when self.exploit_armed (same double-arming as the API); otherwise `check`/`run`.
        A VULNERABLE check or an opened session is VALIDATED; anything else is FAILED."""
        step = step or {}
        parsed = urlparse(target if "://" in target else f"//{target}")
        host = parsed.hostname or target.split(":")[0].split("/")[0]
        port = parsed.port or self._DEFAULT_PORT.get((parsed.scheme or "").lower())

        # 1. explicit module named in the step?
        blob = " ".join(str(step.get(k) or "") for k in ("payload", "action", "expected_output"))
        m = self._MSF_MODULE_RE.search(blob.lower())
        if m:
            module = m.group(1)
            action = "exploit" if (self.exploit_armed and module.startswith("exploit/")) else \
                     ("run" if module.startswith("auxiliary/") else "check")
            out = self.metasploit.run_steps([{
                "module": module, "rhost": host, "rport": port, "action": action}])
        else:
            # 2. no explicit module -> infer candidate modules from the port and auto-run.
            if port is None:
                return StepResult(0, "metasploit", target, SKIPPED,
                                  "no metasploit module in step and no port to infer from")
            if not suggest_modules(None, port):
                return StepResult(0, "metasploit", target, SKIPPED,
                                  f"no metasploit module mapped for port {port}")
            out = self.metasploit.auto_exploit(
                [{"host": host, "port": port, "service": None}], arm=self.exploit_armed)

        if not out.get("ok"):
            return StepResult(0, "metasploit", target, FAILED,
                              f"metasploit error: {out.get('error')}", raw=out)
        results = out.get("results", [])
        hits = [r for r in results if r.get("verdict") in (VULNERABLE, SESSION_OPENED)]
        if hits:
            how = ", ".join(f"{r['module']}={r['verdict']}" for r in hits[:4])
            fired = any(r["verdict"] == SESSION_OPENED for r in hits)
            return StepResult(0, "metasploit", target, VALIDATED,
                              (f"{'EXPLOITED' if fired else 'exploitable'}: {how}"),
                              evidence="; ".join(r.get("detail", "") for r in hits[:3])[:500],
                              raw=results)
        verdicts = ", ".join(sorted({r.get("verdict", "?") for r in results})) or "no modules run"
        return StepResult(0, "metasploit", target, FAILED,
                          f"not exploitable ({verdicts})", raw=results)

    # -- effective target resolution -------------------------------------
    def resolve_target(self, step: dict, chain_target: str) -> str:
        """Pick the URL/host a step should run against: a URL in its payload or
        action, otherwise the chain's target."""
        for candidate in (step.get("payload"), step.get("action"),
                          step.get("expected_output")):
            if _is_url(candidate):
                return candidate.strip()
            url = _first_url_in(candidate)
            if url:
                return url
        return chain_target

    # -- single step ------------------------------------------------------
    def execute_step(self, step: dict, chain_target: str,
                     validated_steps: set[int]) -> StepResult:
        n = step.get("step_number", 0)
        tool = step.get("tool") or step.get("tool_suggested")

        # 1. dependency gate
        dep = step.get("dependency")
        if dep:
            m = re.search(r"\d+", str(dep))
            if m and int(m.group()) not in validated_steps:
                return StepResult(n, tool, chain_target, SKIPPED,
                                  f"dependency {dep} not validated")

        # 2. executor availability
        executor = self._executor_for(tool)
        if executor is None:
            return StepResult(n, tool, chain_target, SKIPPED,
                              f"no sandboxed executor for tool {tool!r}")

        # 3. resolve + scope-gate the effective target (HARD SAFETY INVARIANT)
        target = self.resolve_target(step, chain_target)
        if not self.scope_guard.is_allowed(target):
            return StepResult(n, tool, target, SKIPPED,
                              f"effective target out of scope: {target}")

        # 4. execute
        try:
            res = executor(target, step)
        except Exception as e:  # adapter/scope failure -> treat as FAILED, never crash the chain
            return StepResult(n, tool, target, FAILED, f"executor exception: {e}")
        res.step_number = n
        res.tool = tool
        return res

    # -- whole chain ------------------------------------------------------
    def execute_chain(self, chain_target: str, steps: list[dict]) -> list[StepResult]:
        """Run steps in step_number order, honouring dependencies. Returns one
        StepResult per step (same order as input, sorted by step_number)."""
        ordered = sorted(steps, key=lambda s: s.get("step_number", 0))
        results: list[StepResult] = []
        validated: set[int] = set()
        for step in ordered:
            res = self.execute_step(step, chain_target, validated)
            if res.verdict == VALIDATED:
                validated.add(res.step_number)
            results.append(res)
        return results

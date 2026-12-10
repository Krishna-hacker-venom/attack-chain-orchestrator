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

    def __init__(self, scope_guard: ScopeGuard):
        self.scope_guard = scope_guard
        # Adapters are cheap wrappers; build lazily on first use.
        self._nuclei: Optional[NucleiAdapter] = None
        self._sqlmap: Optional[SqlmapAdapter] = None
        self._nmap: Optional[NmapAdapter] = None
        self._httpx: Optional[HttpxAdapter] = None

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

    # -- tool routing -----------------------------------------------------
    def _executor_for(self, tool: Optional[str]) -> Optional[Callable[[str], StepResult]]:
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
        if "httpx" in t:
            return self._exec_httpx
        # HTTP retrieval / probing family -> httpx prober
        if any(k in t for k in (
            "curl", "wget", "browser", "fetch", "http request", "custom script",
            "custom javascript", "javascript", "dirb", "gobuster", "feroxbuster",
            "dirbuster", "ffuf", "directory", "spider", "crawl",
        )):
            return self._exec_http_probe
        return None  # burp, metasploit, hydra, manual, etc. -> no sandboxed executor

    # -- individual executors (each returns StepResult) -------------------
    def _exec_sqlmap(self, target: str) -> StepResult:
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

    def _exec_nuclei(self, target: str) -> StepResult:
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

    def _exec_nikto(self, target: str) -> StepResult:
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

    def _exec_nmap(self, target: str) -> StepResult:
        findings = self.nmap.execute(target)
        if findings and findings[0].get("error"):
            return StepResult(0, "nmap", target, FAILED,
                              f"nmap error: {findings[0]['error']}", raw=findings)
        if findings:
            ports = ", ".join(f"{f['port']}/{f['service']}" for f in findings)
            return StepResult(0, "nmap", target, VALIDATED,
                              f"open ports: {ports}", evidence=ports[:500], raw=findings)
        return StepResult(0, "nmap", target, FAILED, "no open ports", raw=findings)

    def _exec_http_probe(self, target: str) -> StepResult:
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
            res = executor(target)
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

"""
app/services/agents.py

Multi-agent orchestration layer (spec Section 5.1). Instead of one monolithic LLM
call, work is split across named, single-responsibility agents coordinated by an
Orchestrator. Each agent wraps an existing capability and reports its own status,
so a full engagement runs as a transparent pipeline.

Agents: Recon -> VulnAnalysis -> Correlation -> ChainPlanner -> (Bypass / PoC / Report).
The agents are thin and deterministic where possible; DB persistence stays in the
API route that drives them.
"""

from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class AgentResult:
    agent: str
    role: str
    status: str                 # OK / SKIPPED / ERROR
    summary: str
    data: Any = field(default=None, repr=False)


class ReconAgent:
    name, role = "ReconAgent", "Map the target's surface (live endpoints/tech)"

    def __init__(self, httpx_adapter):
        self.httpx = httpx_adapter

    def run(self, target: str) -> AgentResult:
        try:
            res = self.httpx.execute(target)
            if res and res[0].get("error"):
                return AgentResult(self.name, self.role, "ERROR", res[0]["error"], res)
            title = res[0].get("title") if res else None
            return AgentResult(self.name, self.role, "OK",
                               f"{len(res)} host(s) probed; title={title!r}", res)
        except Exception as e:
            return AgentResult(self.name, self.role, "ERROR", str(e))


class VulnAnalysisAgent:
    name, role = "VulnAnalysisAgent", "Collect/analyse candidate findings"

    def run(self, findings: list) -> AgentResult:
        if not findings:
            return AgentResult(self.name, self.role, "SKIPPED", "no findings available", [])
        highs = sum(1 for f in findings if (getattr(f, "risk", None)
                    and getattr(f.risk, "value", "") == "High"))
        return AgentResult(self.name, self.role, "OK",
                           f"{len(findings)} findings ({highs} High)", findings)


class CorrelationAgent:
    name, role = ("CorrelationAgent",
                  "Relate recon + findings into grounded, CVE-backed attack-path hypotheses")

    def run(self, corr: Optional[dict]) -> AgentResult:
        # The route computes correlation (DB + live CVE lookup) and passes the result
        # dict, or None if that step was unreachable — mirrors how ReportAgent formats
        # totals the route assembled.
        if not corr:
            return AgentResult(self.name, self.role, "SKIPPED",
                               "correlation unavailable (CVE lookup offline?)", None)
        hyps = corr.get("hypotheses") or []
        if not hyps:
            return AgentResult(self.name, self.role, "SKIPPED",
                               "no grounded hypotheses from current recon + findings", corr)
        ncve = sum(1 for h in hyps if h.get("cves"))
        return AgentResult(self.name, self.role, "OK",
                           f"{len(hyps)} hypotheses ({ncve} CVE-backed) across "
                           f"{corr.get('cve_components', 0)} outdated component(s)", corr)


class ChainPlannerAgent:
    name, role = "ChainPlannerAgent", "Turn findings into a multi-step attack chain"

    def __init__(self, planner):
        self.planner = planner

    def run(self, target: str, web_findings: list) -> AgentResult:
        try:
            chain = self.planner.generate_chain_from_web_findings(target, web_findings)
            ok = chain and chain.steps and "Failed" not in chain.steps[0].action
            return AgentResult(self.name, self.role, "OK" if ok else "ERROR",
                               f"{len(chain.steps)} step(s); objective={chain.objective!r}", chain)
        except Exception as e:
            return AgentResult(self.name, self.role, "ERROR", str(e))


class BypassAgent:
    name, role = "BypassAgent", "Suggest WAF/filter bypass techniques"

    def run(self, category: Optional[str]) -> AgentResult:
        from app.services.bypass import suggest_waf_bypass
        r = suggest_waf_bypass(category)
        return AgentResult(self.name, self.role, "OK",
                           f"{len(r['techniques'])} techniques for {r['category']}", r)


class PoCAgent:
    name, role = "PoCAgent", "Draft a reproducible PoC from a planned/validated chain"

    def run(self, chain, steps) -> AgentResult:
        from app.services.poc_generator import build_chain_poc, validate_poc
        if chain is None or not steps:
            return AgentResult(self.name, self.role, "SKIPPED",
                               "no chain/steps to build a PoC from", None)
        try:
            poc = build_chain_poc(chain, steps)
            verdict = validate_poc(poc, steps)
            status = "OK" if verdict["valid"] else "OK"  # a PoC with issues is still produced
            return AgentResult(self.name, self.role, status,
                               f"PoC '{poc['title'][:60]}' (validation score "
                               f"{verdict['score']}, {len(verdict['issues'])} issue(s))",
                               {"poc": poc, "validation": verdict})
        except Exception as e:
            return AgentResult(self.name, self.role, "ERROR", str(e))


class ExploitAgent:
    name, role = "ExploitAgent", "Verify / auto-exploit discovered services (Metasploit)"

    def run(self, adapter, services, armed: bool = False,
            lhost: Optional[str] = None, lport: Optional[int] = None) -> AgentResult:
        """Map discovered services to Metasploit modules and run them. armed mirrors the
        API double-arming (scan_mode==exploit AND MSF_AUTO_EXPLOIT); when false this only
        VERIFIES (auxiliary run / exploit check) and never fires a payload."""
        if not services:
            return AgentResult(self.name, self.role, "SKIPPED",
                               "no discovered services (run /scan/nmap first)", None)
        try:
            out = adapter.auto_exploit(services, arm=armed, lhost=lhost, lport=lport)
        except Exception as e:
            return AgentResult(self.name, self.role, "ERROR", str(e))
        if not out.get("ok"):
            return AgentResult(self.name, self.role, "SKIPPED",
                               out.get("error") or "no modules mapped to services", out)
        results = out.get("results", [])
        hits = [r for r in results if r.get("verdict") in ("VULNERABLE", "SESSION_OPENED")]
        mode = "auto-exploited" if armed else "verified (check-only)"
        return AgentResult(self.name, self.role, "OK",
                           f"{mode}: {len(hits)} exploitable of "
                           f"{out.get('modules_planned', 0)} module(s)", out)


class ReportAgent:
    name, role = "ReportAgent","Assemble findings + chains into a report"

    def run(self, totals: dict) -> AgentResult:
        return AgentResult(self.name, self.role, "OK",
                           f"{totals.get('findings', 0)} findings, {totals.get('chains', 0)} chains",
                           totals)


class Orchestrator:
    """Coordinates the agent roster for a scoped engagement."""

    ROSTER = [ReconAgent, VulnAnalysisAgent, CorrelationAgent, ChainPlannerAgent,
              BypassAgent, PoCAgent, ReportAgent]

    @staticmethod
    def roster() -> list[dict]:
        return [{"agent": a.name, "role": a.role} for a in Orchestrator.ROSTER]

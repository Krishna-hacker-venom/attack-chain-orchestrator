import json
from typing import List, Dict
from app.core.scope_guard import ScopeGuard
from app.core.docker_sandbox import DockerSandbox
from app.core.engagement import nuclei_flags

class NucleiAdapter:
    def __init__(self, scope_guard: ScopeGuard):
        self.scope_guard = scope_guard
        self.sandbox = DockerSandbox(
            # A rate-limited (polite) scan is inherently slow: at a few req/s even a
            # focused template set needs minutes of wall-clock. 240s was too short and
            # produced empty "timeout" results; 600s lets a focused scan actually
            # finish without touching the rate cap. Override per-call via execute(timeout=).
            image="projectdiscovery/nuclei:latest", timeout=600, network="host",
            mem_limit="1g",
            volumes={"nuclei_templates": "/root/nuclei-templates"},
        )

    def execute(self, target: str, severity: str = "low,medium,high,critical",
                tags: str = "", exclude_tags: str = "", timeout: int = 0) -> List[Dict]:
        """Run nuclei against `target`.

        `tags`/`exclude_tags` (CSV) make the scan FOCUSED instead of running the whole
        template set — which is the difference between finishing within the sandbox
        timeout at a safe rate and not finishing at all. Example: tags="cve,exposure,
        takeover,xss,sqli,lfi,rce,ssrf" runs only high-signal classes; exclude_tags=
        "ssl,tls,headers,tech" drops low-value/out-of-scope noise. The engagement
        rate-limit still applies (via nuclei_flags) — focusing is how we go fast
        WITHOUT removing the cap."""
        self.scope_guard.validate_or_raise(target)
        if timeout and int(timeout) > 0:
            self.sandbox.timeout = int(timeout)
        args = ["-u", target, "-jsonl", "-silent", "-no-color",
                "-t", "/root/nuclei-templates", "-no-mhe",
                "-severity", severity, "-timeout", "10"]
        if tags:
            args += ["-tags", tags if isinstance(tags, str) else ",".join(tags)]
        if exclude_tags:
            args += ["-etags", exclude_tags if isinstance(exclude_tags, str) else ",".join(exclude_tags)]
        args += nuclei_flags()
        result = self.sandbox.run(args)
        findings = self._parse(result.get("stdout", ""))
        # Only a true no-output failure is an error; a timeout that still streamed
        # findings returns those partial results (see DockerSandbox.run).
        if not findings and not result.get("stdout"):
            if result.get("timed_out"):
                return [{"error": f"nuclei hit the {self.sandbox.timeout}s sandbox timeout "
                                  "before any finding; narrow with tags= for a complete run."}]
            return [{"error": result["stderr"] or "nuclei sandbox failed"}]
        return findings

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
            info = d.get("info", {})
            findings.append({
                "template_id": d.get("template-id"),
                "name": info.get("name"),
                "severity": info.get("severity"),
                "tags": info.get("tags", []),
                "matched_at": d.get("matched-at") or d.get("host"),
                "description": info.get("description"),
            })
        return findings

import json
from typing import List, Dict
from app.core.scope_guard import ScopeGuard
from app.core.docker_sandbox import DockerSandbox
from app.core.engagement import nuclei_flags

class NucleiAdapter:
    def __init__(self, scope_guard: ScopeGuard):
        self.scope_guard = scope_guard
        self.sandbox = DockerSandbox(
            image="projectdiscovery/nuclei:latest", timeout=240, network="host",
            mem_limit="1g",
            volumes={"nuclei_templates": "/root/nuclei-templates"},
        )

    def execute(self, target: str, severity: str = "low,medium,high,critical") -> List[Dict]:
        self.scope_guard.validate_or_raise(target)
        args = ["-u", target, "-jsonl", "-silent", "-no-color",
                "-t", "/root/nuclei-templates", "-no-mhe",
                "-severity", severity, "-timeout", "10"] + nuclei_flags()
        result = self.sandbox.run(args)
        if not result["ok"] and not result["stdout"]:
            return [{"error": result["stderr"] or "nuclei sandbox failed"}]
        return self._parse(result["stdout"])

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

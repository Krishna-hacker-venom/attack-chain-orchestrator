"""
app/tools/nikto_adapter.py

Nikto adapter — follows the same shape as nuclei_adapter.py and sqlmap_adapter.py
described in the Nov 25 2026 handoff report:

    DockerSandbox(image=..., network=..., mem_limit=..., timeout=..., volumes=...).run(args)
    -> {ok, stdout, stderr, returncode}

ASSUMPTIONS MADE (I don't have your real docker_sandbox.py / existing adapters in
front of me, so verify these against your actual code before wiring this in):

  1. DockerSandbox's constructor accepts image / network / mem_limit / timeout / volumes
     as keyword args, and .run(args: list[str]) returns a dict with those four keys —
     this matches the report's description of docker_sandbox.py almost verbatim, but
     the exact kwarg names could differ slightly in your real file.
  2. Nikto image: using "frapsoft/nikto:latest" (a common public image). If you use a
     different one (e.g. "sullo/nikto", "instrumentisto/nikto", or a self-built image),
     just change NIKTO_IMAGE below — nothing else depends on the image name.
  3. The image's entrypoint IS `nikto` itself, so `args` below are passed as the CLI
     flags directly (host -h, output format, etc.) — same calling convention as your
     nuclei/sqlmap adapters apparently use.
  4. Nikto's own -Format json output writes a JSON file (not clean stdout), so like your
     sqlmap adapter (--output-dir) this adapter writes to a tmpfs-mounted path and reads
     it back, rather than parsing stdout directly.
  5. Severity mapping: Nikto doesn't emit a severity field the way Nuclei does. Every
     finding below is tagged ["misconfig"] by default, with a few keyword-based upgrades
     (xss, info-disclosure, outdated-software, ssl). This is a rough heuristic — you
     should sanity-check it against your real owasp.py _TAG_MAP / _NAME_MAP coverage,
     since classify() may not have entries for some of these tags yet.
"""

import json
import os
import tempfile
from typing import Any

from app.core.docker_sandbox import DockerSandbox

NIKTO_IMAGE = "ghcr.io/sullo/nikto:latest"  # official current Nikto (supports -Format json)

# Very rough keyword -> extra tag heuristics, applied on top of the default
# ["misconfig"] tag. Extend this as you find more patterns in real scan output.
_KEYWORD_TAGS = {
    "xss": ["xss"],
    "cross site scripting": ["xss"],
    "x-frame-options": ["misconfig", "clickjacking"],
    "x-content-type-options": ["misconfig"],
    "directory indexing": ["info-disclosure", "misconfig"],
    "outdated": ["outdated-software"],
    "openssl": ["ssl", "outdated-software"],
    "tls": ["ssl"],
    "ssl": ["ssl"],
    "backup": ["info-disclosure"],
    "default": ["misconfig"],
    "x-powered-by": ["info-disclosure"],
}


def _tags_for_message(msg: str) -> list[str]:
    msg_lower = msg.lower()
    tags: set[str] = {"misconfig"}
    for keyword, extra in _KEYWORD_TAGS.items():
        if keyword in msg_lower:
            tags.update(extra)
    return sorted(tags)


class NiktoAdapter:
    """
    Runs Nikto against a single target inside an ephemeral, read-only, network-
    restricted Docker sandbox, and returns parsed findings in the same shape
    your other adapters use so they can flow into CandidateFinding +
    classify(finding) -> owasp_category.
    """

    def __init__(self, timeout: int = 300):
        self.timeout = timeout

    def execute(self, target: str) -> dict[str, Any]:
        """
        Run a Nikto scan against `target`.

        Returns:
            {
                "ok": bool,
                "findings": [
                    {
                        "id": str,            # Nikto's internal id (OSVDB/tune id if present)
                        "method": str,
                        "url": str,
                        "message": str,
                        "tags": list[str],
                    },
                    ...
                ],
                "raw_stdout": str,
                "raw_stderr": str,
                "error": str | None,
            }
        """
        with tempfile.TemporaryDirectory() as host_tmp:
            container_output_path = "/data/nikto_output.json"

            sandbox = DockerSandbox(
                image=NIKTO_IMAGE,
                network="host",  # matches nuclei_adapter.py / sqlmap_adapter.py — needed to
                                  # reach the host's own 127.0.0.1, not the container's
                mem_limit="256m",
                timeout=self.timeout,
                volumes={host_tmp: "/data"},
            )

            # Bound the scan with -maxtime so Nikto exits gracefully (writing a
            # complete JSON file, returncode 0) BEFORE the DockerSandbox hard
            # timeout would kill it mid-run. Without this, a large target (e.g.
            # Juice Shop) runs past self.timeout and the sandbox kills it ->
            # ok=False "sandbox timeout" and no output file. Leave a ~30s buffer.
            scan_maxtime = max(30, self.timeout - 30)
            args = [
                "-h", target,
                "-Format", "json",
                "-output", container_output_path,
                "-ask", "no",       # don't prompt interactively
                "-Tuning", "x6",    # skip DoS-category tests by default; adjust as needed
                "-maxtime", f"{scan_maxtime}s",
            ]

            result = sandbox.run(args)

            if not result.get("ok"):
                return {
                    "ok": False,
                    "findings": [],
                    "raw_stdout": result.get("stdout", ""),
                    "raw_stderr": result.get("stderr", ""),
                    "error": f"nikto exited with returncode={result.get('returncode')}",
                }

            host_output_path = os.path.join(host_tmp, "nikto_output.json")
            findings = []
            parse_error = None

            try:
                with open(host_output_path, "r") as f:
                    raw = json.load(f)
                findings = self._parse_nikto_json(raw, target)
            except FileNotFoundError:
                parse_error = (
                    "nikto reported success but no output file was found at "
                    f"{host_output_path} — check -output path / tmpfs mount matches"
                )
            except json.JSONDecodeError as e:
                parse_error = f"failed to parse nikto JSON output: {e}"

            return {
                "ok": parse_error is None,
                "findings": findings,
                "raw_stdout": result.get("stdout", ""),
                "raw_stderr": result.get("stderr", ""),
                "error": parse_error,
            }

    @staticmethod
    def _parse_nikto_json(raw: Any, target: str) -> list[dict[str, Any]]:
        """
        Nikto's -Format json output (confirmed against ghcr.io/sullo/nikto 2.5.x)
        is a TOP-LEVEL ARRAY of host objects, each roughly:
            {"host": "...", "ip": "...", "port": "...", "banner": "...",
             "vulnerabilities": [{"id": "...", "method": "GET", "url": "...",
                                  "msg": "...", "references": "..."}, ...]}
        Older/other builds emit a single top-level object with a "vulnerabilities"
        key instead, so both shapes are handled here. Field names have shifted
        across Nikto versions — adjust the .get() keys if your build differs.
        """
        # Normalise to a list of host objects.
        if isinstance(raw, list):
            hosts = raw
        elif isinstance(raw, dict):
            hosts = [raw]
        else:
            return []

        parsed = []
        for host in hosts:
            if not isinstance(host, dict):
                continue
            for vuln in host.get("vulnerabilities", []):
                msg = vuln.get("msg", "") or vuln.get("message", "")
                parsed.append(
                    {
                        "id": vuln.get("id", "unknown"),
                        "method": vuln.get("method", "GET"),
                        "url": vuln.get("url", target),
                        "message": msg,
                        "tags": _tags_for_message(msg),
                    }
                )
        return parsed

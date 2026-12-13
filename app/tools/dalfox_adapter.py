"""
app/tools/dalfox_adapter.py

Dalfox adapter — fast, parameter-aware XSS scanner (hahwul/dalfox v3.x).

Where XSStrike confirms a single reflected vector, Dalfox is the heavier XSS
workhorse: it mines parameters, classifies the reflection context, fires a tuned
payload matrix (reflected / stored / DOM), optionally verifies execution in a real
DOM, and can register an out-of-band callback for blind XSS. It runs the official
`hahwul/dalfox` container through the project DockerSandbox (network=host so it can
reach an in-scope target, memory-capped, auto-removed, hard timeout).

Detection-only contract: Dalfox *detects* XSS — a `V` (verified) finding means dalfox
asserts the input is injectable, but it is still persisted as a HYPOTHESIS for a human
to confirm against the real app before it is reported. The engagement rate cap
(ENGAGEMENT_RPS) and identification/auth headers come from the single source of truth
in app.core.engagement (`dalfox_flags`) — the adapter never re-derives pacing inline.

The JSON parser (`parse_dalfox_json`) and severity mapping are module-level pure
functions so they are unit-testable from a saved report without Docker.
"""

import json
from typing import List, Dict, Optional

from app.core.scope_guard import ScopeGuard
from app.core.docker_sandbox import DockerSandbox
from app.core.engagement import dalfox_flags

DALFOX_IMAGE = "hahwul/dalfox:latest"

# dalfox finding `type` -> (our severity tier, human label). V=verified exploitable,
# R=reflected (needs confirmation), A=DOM/AST static finding, G=grep/informational,
# I=informational. Only V/R/A are real XSS signals; G/I are context.
_TYPE_SEVERITY = {
    "V": ("high", "verified"),
    "R": ("medium", "reflected"),
    "A": ("medium", "dom"),
    "G": ("info", "grep"),
    "I": ("info", "informational"),
}


def parse_dalfox_json(stdout: str) -> Dict:
    """Parse dalfox v3 `--format json` output into {findings, meta}.

    dalfox v3 emits a single JSON object `{"findings": [...], "meta": {...}}` (older
    versions emitted a bare array — both are handled). Each finding is normalised to the
    field set the rest of the pipeline expects. Returns {} when stdout holds no JSON."""
    stdout = (stdout or "").strip()
    if not stdout:
        return {}
    # Find the JSON payload even if a stray log line slipped past --silence.
    try:
        doc = json.loads(stdout)
    except json.JSONDecodeError:
        start = stdout.find("{")
        arr = stdout.find("[")
        if start < 0 and arr < 0:
            return {}
        cut = min([i for i in (start, arr) if i >= 0])
        try:
            doc = json.loads(stdout[cut:])
        except json.JSONDecodeError:
            return {}

    if isinstance(doc, list):              # legacy bare-array schema
        raw, meta = doc, {}
    else:
        raw, meta = doc.get("findings", []) or [], doc.get("meta", {}) or {}

    findings = []
    for f in raw:
        t = (f.get("type") or "").upper()
        severity, kind = _TYPE_SEVERITY.get(t, ("info", t.lower() or "unknown"))
        findings.append({
            "tool": "dalfox",
            "name": "Cross-Site Scripting (XSS)",
            "type": t,
            "kind": kind,                  # verified / reflected / dom / grep / informational
            "severity": severity,
            "cwe": f.get("cwe") or "CWE-79",
            "param": f.get("param"),
            "method": f.get("method") or "GET",
            "inject_type": f.get("inject_type"),
            "location": f.get("location"),
            "detection_method": f.get("detection_method"),
            "confidence": f.get("confidence"),
            "url": f.get("data"),          # full URL carrying the payload
            "payload": (f.get("payload") or "")[:500],
            "evidence": (f.get("evidence") or f.get("message_str") or "")[:500],
        })
    return {"findings": findings, "meta": meta}


class DalfoxAdapter:
    """Runs dalfox in a sandbox against one parameterised URL (detection)."""

    def __init__(self, scope_guard: ScopeGuard, timeout: int = 600):
        self.scope_guard = scope_guard
        self.timeout = timeout

    def execute(self, target: str, method: str = "GET",
                data: Optional[str] = None, cookies: Optional[str] = None,
                blind_url: Optional[str] = None, extra_headers: Optional[List[str]] = None,
                params: Optional[List[str]] = None, waf_evasion: bool = False,
                follow_redirects: bool = False, deep_dom: bool = False,
                min_confidence: str = "low", timeout: int = 0) -> Dict:
        """Scan `target` (a URL, ideally with a query parameter) for XSS.

        method/data:   test a POST/PUT body (`-X`, `-d`).
        cookies:       session cookies to scan authenticated (`--cookies`).
        blind_url:     OOB callback URL for blind XSS (`-b`); operator-provided.
        extra_headers: additional `-H "Name: value"` lines (on top of the engagement
                       identification/auth headers that dalfox_flags() already adds).
        params:        restrict to specific parameter names (`-p`).
        waf_evasion:   stealthy one-at-a-time pacing with backoff (`--waf-evasion`).
        deep_dom:      keep DOM/AST analysis (default); False still runs it — dalfox only
                       disables it with --skip-ast-analysis, which we never force on.
        min_confidence low|high: drop low-confidence findings when 'high'.
        """
        self.scope_guard.validate_or_raise(target)

        args = ["./dalfox", "url", target, "--format", "json", "--silence"]
        if method and method.upper() != "GET":
            args += ["-X", method.upper()]
        if data:
            args += ["-d", data]
        if cookies:
            args += ["--cookies", cookies]
        if blind_url:
            args += ["-b", blind_url]
        for h in (extra_headers or []):
            args += ["-H", h]
        for p in (params or []):
            args += ["-p", p]
        if waf_evasion:
            args.append("--waf-evasion")
        if follow_redirects:
            args.append("-F")
        if min_confidence in ("low", "high"):
            args += ["--min-confidence", min_confidence]
        args += dalfox_flags()             # engagement rate cap + identification/auth headers

        sandbox = DockerSandbox(
            image=DALFOX_IMAGE,
            timeout=int(timeout) if timeout and int(timeout) > 0 else self.timeout,
            network="host", mem_limit="1g",
        )
        res = sandbox.run(args)
        parsed = parse_dalfox_json(res.get("stdout", ""))

        # dalfox EXITS NON-ZERO when it finds XSS, so returncode alone is not failure.
        # Treat a parseable report (even empty) as success; only a no-JSON run is an error.
        if not parsed:
            if res.get("timed_out"):
                return {"ok": False, "timed_out": True,
                        "error": (f"dalfox hit the {self.timeout}s sandbox timeout before "
                                  "emitting a report. Narrow with -p params, raise the "
                                  "timeout, or raise ENGAGEMENT_RPS."),
                        "findings": []}
            blob = ((res.get("stderr") or "") + "\n" + (res.get("stdout") or "")).strip()
            if "docker not available" in blob:
                return {"ok": False, "error": "Docker is not available to run dalfox.",
                        "findings": []}
            return {"ok": False,
                    "error": blob[-600:] or f"dalfox produced no report (rc={res.get('returncode')}).",
                    "findings": []}

        findings = parsed.get("findings", [])
        return {
            "ok": True,
            "findings": findings,
            "meta": parsed.get("meta", {}),
            "verified_count": sum(1 for f in findings if f["type"] == "V"),
        }

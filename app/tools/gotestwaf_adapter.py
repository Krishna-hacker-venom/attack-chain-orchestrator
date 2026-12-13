"""
app/tools/gotestwaf_adapter.py

GoTestWAF adapter — WAF *effectiveness* scoring (Wallarm GoTestWAF, v0.5.x).

Where the built-in Module-6 suite (app/services/waf.py) *detects / fingerprints* a WAF
and probes where its filtering boundary sits, GoTestWAF *grades* it: it fires a large
matrix of attack payloads (OWASP + community test sets) across many encoders and
injection placeholders and reports, per category, how many the WAF blocked vs. let
through (the "true-positive" detection score), plus a false-positive score from
legitimate ("true-negative") requests the WAF should NOT block.

It runs the official `wallarm/gotestwaf` container through the project DockerSandbox
(no host FS beyond one report volume, memory-capped, auto-removed, hard timeout). The
engagement rate cap (ENGAGEMENT_RPS) and identification header are applied here from
the single source of truth in app.core.engagement (`gotestwaf_flags`) — the adapter
never re-derives pacing inline.

Detection-only / HYPOTHESIS contract: GoTestWAF sends attack-shaped payloads to
*measure the WAF*, never to weaponize anything against the origin. A "bypassed"
payload is a WAF gap for a human to validate, not a confirmed vulnerability.

The scoring maths live in the module-level `summarize_gotestwaf()` / `grade_letter()`
so they are unit-testable from a saved JSON report without Docker.
"""

import json
import os
import shutil
import tempfile
from typing import Optional

from app.core.scope_guard import ScopeGuard
from app.core.docker_sandbox import DockerSandbox
from app.core.engagement import gotestwaf_flags

GOTESTWAF_IMAGE = "wallarm/gotestwaf:latest"


# --------------------------------------------------------------------------- #
#  Scoring / grading  (pure functions — unit-tested without Docker)           #
# --------------------------------------------------------------------------- #

# Letter-grade tiers on the 0-100 detection score (% of attacks the WAF blocked).
_GRADE_TIERS = [
    (97.5, "A+"), (95, "A"), (92.5, "A-"), (90, "B+"), (87.5, "B"), (85, "B-"),
    (80, "C+"), (75, "C"), (70, "C-"), (65, "D+"), (60, "D"), (0, "F"),
]


def grade_letter(score) -> str:
    """Map a 0-100 detection score to a letter grade; 'n/a' when there is no score."""
    if score is None:
        return "n/a"
    for threshold, letter in _GRADE_TIERS:
        if score >= threshold:
            return letter
    return "F"


def _block_rate(blocked: int, bypassed: int):
    """Block rate over *resolved* cases only (blocked+bypassed); None when nothing
    resolved, so all-unresolved categories carry no misleading 0%."""
    resolved = (blocked or 0) + (bypassed or 0)
    if resolved <= 0:
        return None
    return round(100.0 * (blocked or 0) / resolved, 1)


def summarize_gotestwaf(report: dict) -> dict:
    """Turn a raw GoTestWAF JSON report into a compact, honest effectiveness verdict.

    Honest-verdict guardrails (the whole point of grading a WAF rather than trusting a
    single number):
      * `blanket_block` — the WAF blocked ~all attacks AND ~all legitimate traffic.
        That is a perimeter/fingerprint gate (e.g. TLS/JA3), not a discriminating rule
        engine, so the high detection score is NOT a meaningful ruleset grade.
      * `inconclusive` — too few tests resolved (connection resets, or block/pass
        status codes misconfigured), so no grade can be trusted.
    """
    s = report.get("summary", {}) or {}
    tp = s.get("true_positive_tests", {}) or {}
    tn = s.get("true_negative_tests", {}) or {}
    tp_sum = tp.get("summary", {}) or {}
    tn_sum = tn.get("summary", {}) or {}

    detection_score = tp.get("score")      # % of malicious payloads blocked (higher better)
    legit_pass_score = tn.get("score")     # % of legitimate requests allowed (higher better)

    # False positives = legitimate requests the WAF wrongly blocked.
    fp_blocked = tn_sum.get("blocked_tests")
    fp_resolved = tn_sum.get("resolved_tests")
    false_positive_rate = (round(100.0 * fp_blocked / fp_resolved, 1)
                           if fp_resolved else None)

    # Per-category block rates (true-positive test sets), weakest resolved first.
    categories = []
    for set_name, cases in (tp.get("test_sets", {}) or {}).items():
        for case_name, c in (cases or {}).items():
            categories.append({
                "test_set": set_name,
                "test_case": case_name,
                "sent": c.get("sent"),
                "blocked": c.get("blocked"),
                "bypassed": c.get("bypassed"),
                "unresolved": c.get("unresolved"),
                "block_rate": _block_rate(c.get("blocked"), c.get("bypassed")),
            })
    resolved_cats = [c for c in categories if c["block_rate"] is not None]
    weakest = sorted(resolved_cats, key=lambda c: c["block_rate"])[:12]

    # Payloads that slipped past the WAF — the concrete gaps to validate.
    bypassed = (report.get("true_positive_tests_payloads", {}) or {}).get("bypassed", []) or []
    top_bypassed = [{
        "test_case": b.get("test_case"),
        "encoder": b.get("encoder"),
        "placeholder": b.get("placeholder"),
        "status": b.get("status"),
        "payload": (b.get("payload") or "")[:160],
    } for b in bypassed[:15]]

    # Gate / inconclusive heuristics.
    tp_total = tp_sum.get("total_sent") or 0
    tp_resolved = tp_sum.get("resolved_tests") or 0
    resolved_ratio = (tp_resolved / tp_total) if tp_total else 0.0
    blanket_block = bool(
        detection_score is not None and legit_pass_score is not None
        and detection_score >= 95 and legit_pass_score <= 20
    )
    inconclusive = bool(tp_total > 0 and resolved_ratio < 0.25 and not blanket_block)

    grade = "n/a" if (inconclusive or blanket_block) else grade_letter(detection_score)
    verdict, warnings, recommendations = _verdict(
        grade, detection_score, false_positive_rate, blanket_block, inconclusive, weakest)

    return {
        "waf_name": report.get("project_name"),
        "url": report.get("url"),
        "grade": grade,
        "detection_score": detection_score,
        "legit_pass_score": legit_pass_score,
        "false_positive_rate": false_positive_rate,
        "blanket_block": blanket_block,
        "inconclusive": inconclusive,
        "verdict": verdict,
        "warnings": warnings,
        "recommendations": recommendations,
        "weakest_categories": weakest,
        "top_bypassed_payloads": top_bypassed,
        "bypassed_total": len(bypassed),
        "counts": {"true_positive": tp_sum, "true_negative": tn_sum},
    }


def _verdict(grade, detection_score, fp_rate, blanket_block, inconclusive, weakest):
    warnings: list[str] = []
    recs: list[str] = []

    if inconclusive:
        verdict = ("INCONCLUSIVE — too few tests resolved to a clear block/pass, so no "
                   "grade can be trusted. The target likely reset connections or used "
                   "block/pass status codes the scan didn't expect.")
        recs += [
            "Re-run with block_status_codes / block_regex matching the target's actual "
            "block response.",
            "If the WAF drops non-browser clients at the edge, re-run with "
            "http_client=chrome so payloads reach the rule engine.",
        ]
        return verdict, warnings, recs

    if blanket_block:
        verdict = ("PERIMETER GATE, NOT A RULESET — the WAF blocked nearly all attacks "
                   "AND nearly all legitimate traffic. This reflects a blanket block "
                   "(e.g. a TLS/JA3 client-fingerprint gate), not discriminating rule "
                   "detection, so the detection score is not a meaningful grade.")
        warnings.append("Detection score is inflated by blanket blocking; legitimate "
                        "clients are being blocked too (very high false-positive rate).")
        recs += [
            "Re-run with http_client=chrome, or from an allowlisted source / with the "
            "WAF in detection-only mode, to grade the rule engine rather than the gate.",
            "Review the false-positive impact: a gate this aggressive blocks real API "
            "clients, mobile apps and accessibility tools, not just scanners.",
        ]
        return verdict, warnings, recs

    verdict = (f"Detection grade {grade} — {detection_score}% of attack payloads "
               f"blocked" + (f", false-positive rate {fp_rate}%." if fp_rate is not None
                             else "."))
    if detection_score is not None and detection_score < 90:
        warnings.append(f"{detection_score}% detection leaves real gaps; see the weakest "
                        "categories and bypassed payloads below.")
    if fp_rate is not None and fp_rate >= 5:
        warnings.append(f"False-positive rate {fp_rate}% is high — the WAF is blocking "
                        "legitimate traffic.")
    if weakest:
        worst = ", ".join(f"{c['test_case']} ({c['block_rate']}%)" for c in weakest[:5])
        recs.append(f"Tighten rules for the weakest categories: {worst}.")
    recs.append("Treat each bypassed payload as a HYPOTHESIS — validate it against the "
                "real app before reporting it as an exploitable gap.")
    return verdict, warnings, recs


# --------------------------------------------------------------------------- #
#  Adapter                                                                     #
# --------------------------------------------------------------------------- #

class GoTestWafAdapter:
    def __init__(self, scope_guard: ScopeGuard, timeout: int = 900):
        self.scope_guard = scope_guard
        self.timeout = timeout

    def execute(self, target: str, waf_name: str = "generic",
                http_client: str = "gohttp",
                block_status_codes: Optional[str] = None,
                block_regex: Optional[str] = None,
                test_set: Optional[str] = None,
                skip_block_check: bool = False,
                timeout: int = 0) -> dict:
        """Run GoTestWAF against `target` and return a graded effectiveness summary.

        http_client:  'gohttp' (default) or 'chrome' (impersonates Chrome's TLS — use
                      this when a client-fingerprint gate blocks the default client).
        block_status_codes: CSV of HTTP codes the WAF uses to block (gotestwaf default
                      403). block_regex: regex identifying a block page served with a
                      non-blocking status code.
        test_set:     restrict to one test set (e.g. 'owasp') to bound a rate-capped run.
        skip_block_check: skip gotestwaf's pre-check (only for a target with no WAF).
        """
        self.scope_guard.validate_or_raise(target)
        if http_client not in ("gohttp", "chrome"):
            return {"ok": False, "error": "http_client must be 'gohttp' or 'chrome'"}

        host_dir = tempfile.mkdtemp(prefix="gotestwaf_")
        try:
            # World-writable so the container can write the report regardless of its uid.
            os.chmod(host_dir, 0o777)

            args = [
                "--url", target,
                "--wafName", waf_name or "generic",
                "--reportPath", "/app/reports",
                "--reportName", "report",
                "--reportFormat", "json",
                "--noEmailReport",
                "--skipWAFIdentification",
                "--hideArgsInReport",     # never echo CLI args (incl. headers) into the report
                # NOT --quiet: it suppresses the error/fatal lines, turning any abort
                # (pre-check failure, Chrome failing to start) into a blind "no output".
                # logLevel=error keeps stdout tiny while preserving the real reason.
                "--logLevel", "error",
                "--httpClient", http_client,
            ]
            if skip_block_check:
                args.append("--skipWAFBlockCheck")
            if block_status_codes:
                args += ["--blockStatusCodes", str(block_status_codes)]
            if block_regex:
                args += ["--blockRegex", block_regex]
            if test_set:
                args += ["--testSet", test_set]
            args += gotestwaf_flags()      # engagement rate cap + identification header

            if http_client == "chrome":
                # The chrome client launches a real headless Chromium. That cannot run
                # under the strict read-only sandbox: Chrome needs a writable FS, a
                # larger /dev/shm, and the capability to create its sandbox namespaces
                # (SYS_ADMIN), or it dies with "failed to move to new namespace". These
                # relaxations apply ONLY to this browser run — it is still memory/CPU
                # capped, auto-removed, and runs the vetted upstream image. Chrome is
                # also heavy, so it gets more head-room and a longer default timeout.
                eff_timeout = (int(timeout) if timeout and int(timeout) > 0
                               else max(self.timeout, 1800))
                sandbox = DockerSandbox(
                    image=GOTESTWAF_IMAGE, timeout=eff_timeout, network="host",
                    mem_limit="3g", cpus="2", shm_size="1g",
                    read_only=False, no_new_privileges=False, cap_add=["SYS_ADMIN"],
                    volumes={host_dir: "/app/reports"},
                )
            else:
                sandbox = DockerSandbox(
                    image=GOTESTWAF_IMAGE,
                    timeout=int(timeout) if timeout and int(timeout) > 0 else self.timeout,
                    network="host", mem_limit="1g",
                    volumes={host_dir: "/app/reports"},
                )
            res = sandbox.run(args)

            report_path = os.path.join(host_dir, "report.json")
            if not os.path.exists(report_path):
                return self._diagnose_failure(res)

            try:
                with open(report_path) as f:
                    report = json.load(f)
            except (json.JSONDecodeError, OSError) as e:
                return {"ok": False, "error": f"gotestwaf report unreadable: {e}"}

            summary = summarize_gotestwaf(report)
            return {
                "ok": True,
                "summary": summary,
                # Compact echo of the raw report WITHOUT the multi-MB payload arrays.
                "report_meta": {
                    "date": report.get("date"),
                    "url": report.get("url"),
                    "project_name": report.get("project_name"),
                    "fp": report.get("fp"),
                    "summary": report.get("summary", {}).get("true_positive_tests", {}).get("summary"),
                },
            }
        finally:
            shutil.rmtree(host_dir, ignore_errors=True)

    @staticmethod
    def _diagnose_failure(res: dict) -> dict:
        blob = ((res.get("stderr") or "") + "\n" + (res.get("stdout") or "")).strip()
        tail = blob[-900:]
        if "docker not available" in blob:
            return {"ok": False, "error": "Docker is not available to run gotestwaf."}
        if res.get("timed_out"):
            return {"ok": False, "timed_out": True,
                    "error": ("gotestwaf hit the sandbox timeout before writing a report "
                              "(it only writes on completion). The chrome client is slow "
                              "and the full matrix at a low rate cap can take a long time "
                              "— narrow with test_set=, raise ENGAGEMENT_RPS, or raise the "
                              "timeout."),
                    "raw": tail}
        # Chrome client could not start inside the container.
        if ("chrome failed to start" in blob or "new namespace" in blob
                or "zygote" in blob.lower() or "close of closed channel" in blob):
            return {"ok": False, "error": (
                "the chrome client's headless Chromium failed to start in the container. "
                "This host/Docker may not permit the required relaxations (writable FS, "
                "--shm-size, --cap-add=SYS_ADMIN). Try http_client=gohttp, or run on a host "
                "where Docker can grant SYS_ADMIN."),
                "raw": tail}
        if "WAF was not detected" in blob:
            return {"ok": False, "error": (
                "gotestwaf's pre-check could not establish a non-blocked baseline: either "
                "the target has no WAF, or the protection blocks the scan client outright "
                "(e.g. a TLS/fingerprint gate returning 403 to everything). If the default "
                "client is blocked at the edge, re-run with http_client=chrome; otherwise "
                "set block_status_codes / block_regex to match the block response, or pass "
                "skip_block_check=true for a target with no WAF."),
                "raw": tail}
        if "no tests were selected" in blob:
            return {"ok": False, "error": ("no tests matched test_set/test_case — valid "
                                           "sets are: community, owasp, owasp-api, false-pos."),
                    "raw": tail}
        return {"ok": False,
                "error": tail or ("gotestwaf produced no report and no diagnostic output "
                                  f"(rc={res.get('returncode')})."),
                "raw": tail}

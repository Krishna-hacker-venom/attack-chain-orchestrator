"""
app/services/validator.py

Non-destructive finding validator — the false-positive killer (gap #1), built on
the Step-1 evidence capture (app/services/evidence.py).

For a HYPOTHESIS finding it RE-OBSERVES the target with a safe, deterministic,
GET-only check and returns a verdict:
  * VALIDATED  — the vuln signal is still reproducible (proof captured)
  * REJECTED   — the signal is provably gone on re-check => false positive
  * UNVERIFIED — this finding class can't be auto-checked safely => leave it a
                 HYPOTHESIS for a human (we NEVER reject what we cannot disprove)

It never exploits. Verdicts come only from re-observed, captured evidence, so the
result is grounded (gap #5) and reproducible (gap #4). Categories covered are the
bulk of scanner noise: missing security headers, info-disclosure headers, cookie
flags, and parameter reflection.
"""

import hashlib
import re
import uuid
from typing import Optional
from urllib.parse import urlparse

from app.services.evidence import capture_http

# A "file exists" claim: a path with a sensitive/backup extension, or a nikto-style
# "interesting backup/cert file found" message. These are the classic noise source on
# SPA/framework targets that return a 200 catch-all for EVERY path.
_FILE_EXT = re.compile(
    r"\.(bak|old|orig|save|swp|tar|tgz|gz|bz2|lzma|zip|rar|7z|war|jar|jks|keystore|"
    r"pem|cer|crt|key|p12|pfx|egg|alz|sql|db|sqlite|dump|log|git|svn|htpasswd|"
    r"htaccess|env|ini|conf|config)$", re.I)
_FILE_KW = ("backup", "cert file", "interesting file", "file found", "htpasswd",
            "backup/cert")

# Per-host "what does a definitely-nonexistent path return" baseline, computed once
# per validation sweep. If a claimed file returns the SAME thing, it's the catch-all.
_baseline_cache: dict = {}


def _sha256(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8", "replace")).hexdigest()


def _catch_all_baseline(url: str, headers, timeout):
    p = urlparse(url)
    if p.netloc in _baseline_cache:
        return _baseline_cache[p.netloc]
    probe = f"{p.scheme}://{p.netloc}/aco-nonexistent-{uuid.uuid4().hex[:12]}.doesnotexist"
    _, r = capture_http(probe, headers=headers, timeout=timeout)
    base = None if r is None else (r.status_code, _sha256(r.text or ""))
    _baseline_cache[p.netloc] = base
    return base

# Security headers that SHOULD be present; the finding says one is missing. If it is
# still absent on re-check the finding holds; if it is now present it was a false alarm.
_HEADER_ALIASES = {
    "content-security-policy": ("content security policy", "csp header", " csp"),
    "x-frame-options": ("x-frame-options", "anti-clickjacking", "clickjacking"),
    "strict-transport-security": ("strict-transport-security", "hsts", "strict transport"),
    "x-content-type-options": ("x-content-type-options", "nosniff", "content type options"),
    "referrer-policy": ("referrer-policy", "referrer policy"),
    "permissions-policy": ("permissions-policy", "feature-policy", "permissions policy"),
}
# Headers/markers that SHOULD be absent; their presence is the finding (info leak).
_LEAK_MARKERS = ("server leaks", "x-powered-by", "powered by", "version information",
                 "server version", "x-aspnet-version")

_REFLECT_MARKER = "acoRefl3ct9173x"


def _which_header(name_l: str) -> Optional[str]:
    for hdr, aliases in _HEADER_ALIASES.items():
        if any(a in name_l for a in aliases):
            return hdr
    return None


def _result(verdict: str, reason: str, check: str, confidence: str, ev: Optional[dict]) -> dict:
    if ev is not None and reason:
        ev = {**ev, "note": (ev.get("note") + " | " if ev.get("note") else "") + f"{verdict}: {reason}"}
    return {"verdict": verdict, "reason": reason, "check": check,
            "confidence": confidence, "evidence": ev}


def validate_finding(*, alert_name: str, url: str, param: Optional[str] = None,
                     owasp: Optional[str] = None, headers: Optional[dict] = None,
                     timeout: int = 15, pacer=None) -> dict:
    """Re-check ONE finding non-destructively. Returns a verdict dict:
    {verdict, reason, check, confidence, evidence}. `pacer` (engagement.Pacer) keeps
    the re-checks within the program's rate cap."""
    name_l = (alert_name or "").lower()
    if not url:
        return _result("UNVERIFIED", "finding has no URL to re-check", "none", "unverified", None)
    if pacer is not None:
        pacer.wait()

    # 1) Info-disclosure header present? (presence IS the vuln)
    if any(m in name_l for m in _LEAK_MARKERS):
        ev, r = capture_http(url, headers=headers, timeout=timeout)
        if r is None:
            return _result("UNVERIFIED", "could not reach target", "leak", "unverified", ev)
        leaked = r.headers.get("server") or r.headers.get("x-powered-by") \
            or r.headers.get("x-aspnet-version")
        if leaked:
            return _result("VALIDATED", f"disclosure header still present: {str(leaked)[:80]}",
                           "info-disclosure", "high", ev)
        return _result("REJECTED", "disclosure header absent on re-check", "info-disclosure",
                       "false-positive", ev)

    # 2) Missing security header? (absence IS the vuln)
    hdr = _which_header(name_l)
    if hdr:
        ev, r = capture_http(url, headers=headers, timeout=timeout)
        if r is None:
            return _result("UNVERIFIED", "could not reach target", f"header:{hdr}", "unverified", ev)
        present = hdr in {k.lower() for k in r.headers.keys()}
        if present:
            return _result("REJECTED", f"{hdr} IS present on re-check", f"header:{hdr}",
                           "false-positive", ev)
        return _result("VALIDATED", f"{hdr} confirmed missing", f"header:{hdr}", "high", ev)

    # 3) Cookie flag finding?
    if "cookie" in name_l and any(k in name_l for k in ("secure", "httponly", "samesite", "flag")):
        ev, r = capture_http(url, headers=headers, timeout=timeout)
        if r is None:
            return _result("UNVERIFIED", "could not reach target", "cookie", "unverified", ev)
        cookies = r.headers.get_list("set-cookie") if hasattr(r.headers, "get_list") \
            else ([r.headers.get("set-cookie")] if r.headers.get("set-cookie") else [])
        if not cookies:
            return _result("UNVERIFIED", "no Set-Cookie on re-check; can't confirm", "cookie",
                           "unverified", ev)
        flag = "secure" if "secure" in name_l else "httponly" if "httponly" in name_l else "samesite"
        weak = [c for c in cookies if flag not in c.lower()]
        if weak:
            return _result("VALIDATED", f"Set-Cookie still missing '{flag}'", f"cookie:{flag}",
                           "high", ev)
        return _result("REJECTED", f"all cookies now carry '{flag}'", f"cookie:{flag}",
                       "false-positive", ev)

    # 4) CORS / cross-domain misconfiguration: re-request with a throwaway Origin and
    #    see whether the server reflects it (or allows *). Non-destructive GET.
    if any(k in name_l for k in ("cross-domain misconfiguration", "cross domain misconfiguration",
                                 "cors", "access-control-allow-origin")):
        probe = "https://aco-cors-probe.example"
        ev, r = capture_http(url, headers={**(headers or {}), "Origin": probe}, timeout=timeout)
        if r is None:
            return _result("UNVERIFIED", "could not reach target", "cors", "unverified", ev)
        acao = (r.headers.get("access-control-allow-origin") or "")
        creds = (r.headers.get("access-control-allow-credentials") or "").lower() == "true"
        if probe in acao:
            return _result("VALIDATED", f"reflects arbitrary Origin ({'+credentials' if creds else 'no creds'})",
                           "cors", "high" if creds else "medium", ev)
        if acao == "*":
            return _result("VALIDATED", "Access-Control-Allow-Origin: * (wildcard)", "cors", "medium", ev)
        return _result("REJECTED", "no permissive CORS on re-check", "cors", "false-positive", ev)

    # 5) Weak CSP directive (policy IS present but unsafe): confirm the specific weakness.
    if "csp" in name_l or "content security policy" in name_l:
        ev, r = capture_http(url, headers=headers, timeout=timeout)
        if r is None:
            return _result("UNVERIFIED", "could not reach target", "csp", "unverified", ev)
        csp = (r.headers.get("content-security-policy") or "")
        low = csp.lower()
        if not csp:
            return _result("UNVERIFIED", "no CSP header present to evaluate this directive",
                           "csp", "unverified", ev)
        if "wildcard" in name_l and "*" in csp:
            return _result("VALIDATED", "CSP contains a wildcard (*)", "csp:wildcard", "medium", ev)
        if "unsafe-inline" in name_l and "unsafe-inline" in low:
            return _result("VALIDATED", "CSP allows 'unsafe-inline'", "csp:unsafe-inline", "medium", ev)
        if "unsafe-eval" in name_l and "unsafe-eval" in low:
            return _result("VALIDATED", "CSP allows 'unsafe-eval'", "csp:unsafe-eval", "medium", ev)
        if ("no fallback" in name_l or "failure to define" in name_l) and "default-src" not in low:
            return _result("VALIDATED", "CSP defines no default-src fallback", "csp:no-fallback", "medium", ev)
        return _result("UNVERIFIED", "CSP present but the specific weakness wasn't matched",
                       "csp", "unverified", ev)

    # 6) Directory listing / browsing enabled: re-GET and look for an index page.
    if any(k in name_l for k in ("directory browsing", "directory listing")):
        ev, r = capture_http(url, headers=headers, timeout=timeout)
        if r is None:
            return _result("UNVERIFIED", "could not reach target", "dir-listing", "unverified", ev)
        body = (r.text or "").lower()
        if any(m in body for m in ("index of /", "<title>index of", "directory listing for")):
            return _result("VALIDATED", "directory index page served", "dir-listing", "high", ev)
        return _result("REJECTED", "no directory index on re-check", "dir-listing", "false-positive", ev)

    # 7) Reflection / reflected-XSS (needs a parameter): confirm the value reflects
    #    UNENCODED. This proves reflection (grounded), not execution — hence medium.
    if param and any(k in name_l for k in ("cross site scripting", "cross-site scripting",
                                           "xss", "reflect")):
        ev, r = capture_http(url, params={param: _REFLECT_MARKER}, headers=headers, timeout=timeout)
        if r is None:
            return _result("UNVERIFIED", "could not reach target", "reflection", "unverified", ev)
        if _REFLECT_MARKER in (r.text or ""):
            return _result("VALIDATED", f"param '{param}' reflects unencoded (reflection, not execution)",
                           "reflection", "medium", ev)
        return _result("UNVERIFIED", f"param '{param}' did not reflect our marker; needs manual check",
                       "reflection", "unverified", ev)

    # 8) "File exists" claim — the big false-positive source. A SPA/framework that
    #    serves a 200 catch-all for every path makes scanners think dozens of backup
    #    files exist. Compare the claimed path to a known-nonexistent baseline.
    path = urlparse(url).path or ""
    if _FILE_EXT.search(path) or any(k in name_l for k in _FILE_KW):
        ev, r = capture_http(url, headers=headers, timeout=timeout)
        if r is None:
            return _result("UNVERIFIED", "could not reach target", "resource", "unverified", ev)
        status = r.status_code
        ctype = (r.headers.get("content-type") or "").lower()
        base = _catch_all_baseline(url, headers, timeout)
        if status in (404, 410):
            return _result("REJECTED", f"not present (HTTP {status})", "resource", "false-positive", ev)
        if base and status == base[0] and _sha256(r.text or "") == base[1]:
            return _result("REJECTED",
                           "server returns an identical catch-all response for any path "
                           "(SPA/framework fallback) — the file is not actually present",
                           "resource:catch-all", "false-positive", ev)
        if status == 200 and "text/html" not in ctype:
            return _result("VALIDATED", f"distinct resource served ({ctype or 'non-HTML'}), "
                           f"not the catch-all", "resource", "medium", ev)
        return _result("UNVERIFIED", f"response (HTTP {status}) differs from catch-all but is "
                       f"HTML — needs manual check", "resource", "unverified", ev)

    # 9) Not an auto-checkable class — keep it a HYPOTHESIS for a human.
    return _result("UNVERIFIED", "no safe deterministic auto-check for this finding class",
                   "none", "unverified", None)

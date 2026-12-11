"""
app/services/waf.py

Firewall / WAF Bypass Intelligence (spec Module 6). Three capabilities:

  * detect_protection(target)          — passively + with one benign canary, decide
                                         whether a WAF/CDN/protection sits in front of
                                         the target, and name it if its fingerprint is
                                         known (the "custom firewall parser").
  * test_protection_boundary(target)   — send a small set of well-known *detection*
                                         probes and report which ones the protection
                                         blocks vs. lets through — i.e. where the
                                         filtering boundary is. Observational only:
                                         it reports status/length deltas, it does not
                                         exploit anything.
  * suggest_bypass_technique(...)      — thin re-export of the deterministic bypass
                                         library in bypass.py, so Module 6's three
                                         functions live together.

Everything here is for authorized testing, is rate-limited by the caller, and never
fires a working exploit — it only characterises the protection layer so an analyst
can plan. Scope is enforced by the calling route; a scope_guard may also be passed.
"""

import re
import time
import urllib.parse
from typing import Optional

import httpx

from app.core.scope_guard import scoped_get
from app.core.engagement import request_headers
from app.services.bypass import suggest_waf_bypass as suggest_bypass_technique  # re-export

# Known WAF/CDN fingerprints: (label, header-name-substr, header-value-regex).
# Value regex is matched case-insensitively against the header value; an empty
# regex means "presence of the header is enough".
_WAF_SIGNATURES = [
    ("Cloudflare", "server", r"cloudflare"),
    ("Cloudflare", "cf-ray", r""),
    ("AWS WAF / CloudFront", "server", r"cloudfront"),
    ("AWS WAF", "x-amzn-waf-action", r""),
    ("Akamai", "server", r"akamaighost"),
    ("Imperva Incapsula", "x-iinfo", r""),
    ("Imperva Incapsula", "set-cookie", r"incap_ses|visid_incap"),
    ("Sucuri", "server", r"sucuri"),
    ("Sucuri", "x-sucuri-id", r""),
    ("F5 BIG-IP ASM", "set-cookie", r"ts[0-9a-f]{8}|bigipserver"),
    ("Barracuda", "set-cookie", r"barra_counter_session"),
    ("ModSecurity", "server", r"mod_security|modsecurity"),
    ("Wallarm", "server", r"wallarm"),
    ("Fortinet FortiWeb", "set-cookie", r"fortiwafsid"),
]

# Benign detection probes — malicious-*looking* but inert strings used purely to see
# whether a protection layer reacts (same idea as nmap http-waf-detect). They target
# a throwaway query param, never a real sink.
_BOUNDARY_PROBES = [
    ("sqli", "1' OR '1'='1"),
    ("xss", "<script>alert(1)</script>"),
    ("lfi", "../../../../etc/passwd"),
    ("rce", ";cat /etc/passwd"),
    ("generic-sqli-union", "' UNION SELECT NULL--"),
]

_PROBE_PARAM = "q"


def parse_waf_signals(headers: dict, body: str = "", status_code: int = 0) -> list[dict]:
    """The 'custom firewall parser': turn raw HTTP response signals into a list of
    detected-protection hints. Pure function, no network — unit-testable."""
    hits = []
    # Normalise headers to a lower-keyed dict; join duplicate values.
    norm = {}
    for k, v in headers.items():
        norm.setdefault(k.lower(), []).append(str(v))
    for label, hdr, pattern in _WAF_SIGNATURES:
        values = norm.get(hdr.lower())
        if not values:
            continue
        joined = " ; ".join(values)
        if not pattern or re.search(pattern, joined, re.I):
            hits.append({"waf": label, "via": hdr, "evidence": joined[:200]})
    # Body-level block pages. Scan a large slice — block messages often sit AFTER
    # lots of inline CSS/HTML in a styled error page (a 5 KB cap misses them).
    blob = (body or "")[:200_000].lower()
    for needle, label in [("attention required", "Cloudflare"),
                          ("access denied", "generic WAF block page"),
                          ("request blocked", "generic WAF block page"),
                          ("blocked by", "generic WAF block page"),
                          ("web application firewall", "generic WAF block page"),
                          ("incident id", "Imperva/Incapsula"),
                          ("mod_security", "ModSecurity"),
                          ("unishield", "UniShield WAF"),
                          ("cloudflare", "Cloudflare"),
                          ("sucuri", "Sucuri"),
                          ("akamai", "Akamai")]:
        if needle in blob:
            hits.append({"waf": label, "via": "body", "evidence": needle})
    # De-dup by waf label.
    seen, out = set(), []
    for h in hits:
        if h["waf"] in seen:
            continue
        seen.add(h["waf"])
        out.append(h)
    return out


_UA = {"User-Agent": "Mozilla/5.0 (compatible; aco-waf)"}


def _probe_headers(base: Optional[dict] = None) -> dict:
    """Merge the engagement's identification + authenticated-session headers onto a
    probe's base headers, so WAF testing runs as the authorized (optionally
    logged-in) client. Auth headers win over defaults if they collide."""
    return {**(base or _UA), **request_headers()}

# HTTP status codes a WAF/protection layer typically returns when it blocks.
_BLOCK_CODES = (403, 406, 419, 429, 501)


def _send_probe(target: str, payload: str, inject: str, param: str, timeout: int):
    """Send `payload` at the chosen injection point. inject='query' puts it in a
    query parameter; inject='path' appends it to the URL path (like a WAF that
    inspects the path, e.g. /services=<script>…). Returns the httpx Response."""
    if inject == "path":
        base = target.split("?", 1)[0].rstrip("/")
        url = f"{base}/{payload}"            # httpx url-encodes the payload in the path
        return scoped_get(url, timeout=timeout, headers=_probe_headers())
    return scoped_get(target, params={param: payload}, timeout=timeout,
                      headers=_probe_headers())


class BackoffGuard:
    """Auto-backoff / circuit breaker for WAF testing.

    Real WAFs escalate from blocking individual payloads to banning the whole
    source IP (reputation/rate based). This guard watches responses and TRIPS —
    telling callers to stop sending — when it sees signs of a ban, so the tool
    does not deepen an IP block:

    * a *benign* request (baseline/clean) is blocked  -> IP already banned
    * too many *consecutive* blocks (benign or not)   -> likely being banned now
    * an HTTP 429 (rate limited)                       -> honour Retry-After, then
      count toward the streak

    During normal testing a blocked attack payload followed by a passing evasion
    is expected and resets the streak; only a sustained block run or a blocked
    benign request trips the breaker.
    """

    def __init__(self, max_block_streak: int = 6, max_sleep: float = 8.0):
        self.max_block_streak = max_block_streak
        self.max_sleep = max_sleep
        self.block_streak = 0
        self.requests = 0
        self.blocks = 0
        self.slept = 0.0
        self.tripped = False
        self.reason: Optional[str] = None

    def _trip(self, reason: str):
        if not self.tripped:
            self.tripped = True
            self.reason = reason

    def note(self, status_code: int, headers: Optional[dict] = None,
             benign: bool = False) -> bool:
        """Record one response. Returns False once the breaker has tripped."""
        self.requests += 1
        if status_code in _BLOCK_CODES:
            self.blocks += 1
            self.block_streak += 1
            if status_code == 429 and headers:
                ra = headers.get("retry-after") or headers.get("Retry-After")
                try:
                    wait = min(float(ra), self.max_sleep) if ra else 1.0
                except (TypeError, ValueError):
                    wait = 1.0
                if wait > 0:
                    time.sleep(wait)
                    self.slept += wait
            if benign:
                self._trip("a benign request was blocked — source IP appears banned "
                           "by the WAF; stopping to avoid deepening the ban")
            elif self.block_streak >= self.max_block_streak:
                self._trip(f"{self.block_streak} consecutive blocked requests — the WAF "
                           "is likely rate/reputation-banning this IP; stopping")
        else:
            self.block_streak = 0
        return not self.tripped

    def status(self) -> dict:
        return {"tripped": self.tripped, "reason": self.reason,
                "requests": self.requests, "blocks": self.blocks,
                "slept_seconds": round(self.slept, 1)}


def _governed_send(target: str, payload: str, inject: str, param: str,
                   timeout: int, guard: Optional["BackoffGuard"], benign: bool = False):
    """Send a probe through the backoff guard. Returns (response_or_None, ok).
    ok is False when the guard has tripped and no request was sent / should follow."""
    if guard is not None and guard.tripped:
        return None, False
    r = _send_probe(target, payload, inject, param, timeout)
    ok = True if guard is None else guard.note(r.status_code, dict(r.headers), benign=benign)
    return r, ok


def detect_protection(target: str, timeout: int = 15) -> dict:
    """Decide whether a protection layer fronts `target` and name it if possible.
    Probes BOTH a query parameter and the URL path, because some WAFs only inspect
    one of them."""
    try:
        clean = scoped_get(target, timeout=timeout, headers=_probe_headers())
    except Exception as e:
        return {"target": target, "protected": None, "error": f"request failed: {e}"}

    block = (403, 406, 419, 429, 501)
    signals = parse_waf_signals(dict(clean.headers), clean.text, clean.status_code)

    # Case 1: the CLEAN homepage is itself a block page / 403. That means either the
    # whole source IP is blocked (reputation/rate ban) or the WAF challenges every
    # request. Either way: protected, and the operator must know the IP is burned.
    ip_blocked = clean.status_code in block and bool(
        parse_waf_signals(dict(clean.headers), clean.text, clean.status_code))

    # Case 2: clean passes but a malicious canary is blocked (query or path).
    canary_reacted = False
    reacted_via = None
    if not ip_blocked and clean.status_code not in block:
        for inject in ("query", "path"):
            try:
                c = _send_probe(target, "<script>acoprobe</script>", inject, _PROBE_PARAM, timeout)
            except Exception:
                continue
            if c.status_code in block or parse_waf_signals(dict(c.headers), c.text, c.status_code):
                canary_reacted = True
                reacted_via = inject
                signals += parse_waf_signals(dict(c.headers), c.text, c.status_code)
                break

    protected = bool(signals) or canary_reacted or ip_blocked
    names = sorted({s["waf"] for s in signals}) or (["unknown/behavioural"] if (canary_reacted or ip_blocked) else [])
    note = "Detection only; benign canary in query AND path. Apply within authorized scope."
    if ip_blocked:
        note = ("This source IP appears BLOCKED by the WAF — even a clean request returns a "
                "block page (reputation/rate ban). Stop probing from this IP; back off, or "
                "test from an allowed IP. Earlier scans likely triggered the ban.")
    return {
        "target": target,
        "protected": protected,
        "detected": names,
        "signals": signals,
        "canary_reacted": canary_reacted,
        "reacted_via": reacted_via,     # "query" | "path" | None — where the WAF triggered
        "ip_blocked": ip_blocked,       # whole-IP ban: even clean requests are blocked
        "clean_status": clean.status_code,
        "note": note,
    }


# --- Adaptive bypass testing --------------------------------------------------
# Concrete evasion encoders. Each returns a mutated form of a probe so we can test
# whether a given encoding slips past the WAF's filter. These change only the
# *encoding* of a detection probe; nothing here confirms or performs exploitation.
def _url(p: str) -> str:
    return urllib.parse.quote(p, safe="")


def _double_url(p: str) -> str:
    return urllib.parse.quote(urllib.parse.quote(p, safe=""), safe="")


def _mixed_case(p: str) -> str:
    return "".join(c.upper() if i % 2 else c.lower() for i, c in enumerate(p))


# category -> list of (technique_label, transform(probe)->payload)
_EVASIONS = {
    "sqli": [
        ("inline-comment", lambda p: p.replace(" ", "/**/")),
        ("mixed-case", _mixed_case),
        ("whitespace-tab", lambda p: p.replace(" ", "\t")),
        ("url-encode", _url),
        ("double-url-encode", _double_url),
        ("comment-suffix", lambda p: p + "-- -"),
    ],
    "xss": [
        ("tag-case", lambda p: p.replace("script", "ScRiPt")),
        ("img-onerror", lambda p: "<img src=x onerror=alert(1)>"),
        ("svg-onload", lambda p: "<svg/onload=alert(1)>"),
        ("url-encode", _url),
        ("double-url-encode", _double_url),
        ("html-entity", lambda p: p.replace("<", "&lt;").replace(">", "&gt;")),
    ],
    "lfi": [
        ("url-encode-slash", lambda p: p.replace("/", "%2f")),
        ("double-encode-slash", lambda p: p.replace("/", "%252f")),
        ("dot-slash-bypass", lambda p: p.replace("../", "....//")),
        ("url-encode", _url),
    ],
    "rce": [
        ("ifs-substitution", lambda p: p.replace(" ", "${IFS}")),
        ("quote-insertion", lambda p: p.replace("cat", "c''at")),
        ("url-encode", _url),
        ("double-url-encode", _double_url),
    ],
}
# Probe categories that reuse another category's evasions.
_EVASION_ALIASES = {"generic-sqli-union": "sqli"}


def adaptive_boundary_test(target: str, param: Optional[str] = None,
                           categories: Optional[list] = None,
                           inject: str = "both",
                           timeout: int = 15) -> dict:
    """Semi-automated, NON-DESTRUCTIVE WAF-bypass test across injection points.

    For each vuln class AND each injection point (query parameter and/or URL path):
    send the raw probe; if the WAF blocks it, try evasion-encoded variants and report
    which slip past. Testing the path too matters because some WAFs (e.g. UniShield)
    inspect the path but not query params, or vice-versa. "bypassed" = request not
    blocked by the WAF, NOT a confirmed vulnerability. inject: query | path | both.
    """
    p = param or _PROBE_PARAM
    points = ["query", "path"] if inject == "both" else [inject]
    guard = BackoffGuard()

    # Benign baselines up front. A baseline that is itself blocked means the IP is
    # already banned -> the guard trips and we abort before sending any payloads.
    baselines = {}
    for pt in points:
        try:
            r, _ = _governed_send(target, "aco-baseline-123", pt, p, timeout, guard, benign=True)
            baselines[pt] = r.status_code if r is not None else None
        except Exception:
            baselines[pt] = None

    wanted = categories or [c for c, _ in _BOUNDARY_PROBES]
    probe_map = dict(_BOUNDARY_PROBES)
    report = []
    aborted = guard.tripped
    for category in wanted:
        if guard.tripped:
            aborted = True
            break
        probe = probe_map.get(category)
        if probe is None:
            continue
        for pt in points:
            if guard.tripped:
                aborted = True
                break
            base_blocked = baselines.get(pt) in _BLOCK_CODES
            try:
                raw, ok = _governed_send(target, probe, pt, p, timeout, guard)
                if raw is None:
                    aborted = True
                    break
                raw_blocked = raw.status_code in _BLOCK_CODES and not base_blocked
            except Exception as e:
                report.append({"category": category, "inject": pt, "error": str(e)})
                continue

            entry = {
                "category": category, "inject": pt, "probe": probe,
                "raw_status": raw.status_code, "raw_blocked": raw_blocked,
                "variants": [], "bypassed_techniques": [],
            }
            if not raw_blocked:
                entry["result"] = f"not blocked at {pt} (WAF not filtering this class here)"
                report.append(entry)
                continue

            evasions = _EVASIONS.get(_EVASION_ALIASES.get(category, category), [])
            for label, transform in evasions:
                if guard.tripped:
                    aborted = True
                    break
                try:
                    payload = transform(probe)
                    r, ok = _governed_send(target, payload, pt, p, timeout, guard)
                    if r is None:
                        aborted = True
                        break
                except Exception as e:
                    entry["variants"].append({"technique": label, "error": str(e)})
                    continue
                blocked = r.status_code in _BLOCK_CODES
                entry["variants"].append({
                    "technique": label, "payload": payload[:200],
                    "status_code": r.status_code, "blocked": blocked, "bypassed": not blocked,
                })
                if not blocked:
                    entry["bypassed_techniques"].append(label)

            entry["result"] = (
                f"WAF bypassable at {pt} via: " + ", ".join(entry["bypassed_techniques"])
                if entry["bypassed_techniques"]
                else f"WAF blocked all tested evasions at {pt}")
            report.append(entry)

        # Benign re-check between categories: catches the WAF escalating to an IP ban
        # mid-run. If a harmless request is now blocked, the guard trips and we stop.
        if not guard.tripped and points:
            try:
                _governed_send(target, "aco-recheck-ok", points[0], p, timeout, guard, benign=True)
            except Exception:
                pass

    any_bypass = any(e.get("bypassed_techniques") for e in report)
    result = {
        "target": target,
        "param": p,
        "inject_points": points,
        "baselines": baselines,
        "waf_active": any(e.get("raw_blocked") for e in report),
        "classes": report,
        "any_bypass_found": any_bypass,
        "aborted": aborted or guard.tripped,
        "backoff": guard.status(),
        "note": "Benign evasion-encoded detection probes in query and/or path. 'bypassed' = "
                "request not blocked by the WAF, NOT a confirmed vulnerability. Human "
                "validation required; run only within authorized scope.",
    }
    if result["aborted"]:
        result["note"] = ("ABORTED by auto-backoff: " + (guard.reason or "WAF ban detected")
                          + ". Partial results below. Stop testing from this IP; wait for the "
                          "ban to clear or use an allowed IP. " + result["note"])
    return result


def test_protection_boundary(target: str, param: Optional[str] = None,
                             timeout: int = 15) -> dict:
    """Send benign detection probes and report which are blocked vs. pass through.

    Observational: reports HTTP status + response-length delta per probe category,
    revealing where the filtering boundary is. Never exploits — the probes are inert
    strings on a throwaway query parameter.
    """
    p = param or _PROBE_PARAM
    # Baseline with a harmless value.
    _boundary_ua = {"User-Agent": "Mozilla/5.0 (compatible; aco-waf-boundary)"}
    try:
        base = scoped_get(target, params={p: "aco-baseline-123"}, timeout=timeout,
                          headers=_probe_headers(_boundary_ua))
    except Exception as e:
        return {"target": target, "error": f"baseline request failed: {e}"}

    base_len = len(base.text or "")
    base_code = base.status_code
    results = []
    for category, probe in _BOUNDARY_PROBES:
        try:
            r = scoped_get(target, params={p: probe}, timeout=timeout,
                           headers=_probe_headers(_boundary_ua))
            blocked = (r.status_code in (403, 406, 419, 429, 501)
                       and base_code not in (403, 406, 419, 429, 501))
            results.append({
                "category": category, "probe": probe,
                "status_code": r.status_code,
                "length_delta": len(r.text or "") - base_len,
                "blocked": blocked,
            })
        except Exception as e:
            results.append({"category": category, "probe": probe, "error": str(e)})

    blocked = [r for r in results if r.get("blocked")]
    return {
        "target": target,
        "param": p,
        "baseline": {"status_code": base_code, "length": base_len},
        "probes": results,
        "blocked_count": len(blocked),
        "passed_count": len(results) - len(blocked),
        "boundary": "protection blocks: " + (", ".join(r["category"] for r in blocked)
                                             if blocked else "none (no probe blocked)"),
        "note": "Benign detection probes only; no exploitation performed.",
    }

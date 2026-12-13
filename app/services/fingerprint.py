"""
app/services/fingerprint.py

Technology fingerprinting for the correlation engine — extracts a component
inventory {name, version, ecosystem, evidence} from a target using only
non-destructive GETs (via app.services.evidence.capture_http).

Signals, most reliable first:
  * response headers  — Server, X-Powered-By, X-AspNet-Version, X-Generator
  * cookies           — framework hints (connect.sid→Express, PHPSESSID→PHP, …)
  * HTML              — <meta generator>, ng-version, versioned <script>/<link> srcs
  * JS bundles        — a bounded scan of same-origin scripts for library banners

Everything observed is real and evidence-tagged. version/ecosystem drive the CVE
lookup: JS libs carry ecosystem="npm" (OSV, version-aware); servers/frameworks carry
ecosystem=None (NVD keyword). Thin output is honest — a stripped modern SPA simply
exposes little.
"""

import re
from urllib.parse import urljoin, urlparse

from app.services.evidence import capture_http

_VER = r"(\d+\.\d+(?:\.\d+)?)"

# JS libraries we recognize → OSV npm package name (so lookups are version-aware).
_NPM_LIBS = {
    "jquery", "angular", "angularjs", "react", "react-dom", "vue", "lodash",
    "underscore", "bootstrap", "moment", "handlebars", "backbone", "ember",
    "knockout", "d3", "axios", "express", "mustache", "dompurify", "requirejs",
}
# Cookie name (lowercased) → framework (no version from a cookie alone).
_COOKIE_HINTS = {
    "connect.sid": ("express", None), "phpsessid": ("php", None),
    "jsessionid": ("java", None), "asp.net_sessionid": ("asp.net", None),
    "laravel_session": ("laravel", None), "_rails_session": ("ruby on rails", None),
    "ci_session": ("codeigniter", None), "django": ("django", None),
}
# Header tokens that are really a different product, and/or whose embedded version is
# NOT the product's own version. value = (canonical_name, drop_version).
#   "Apache-Coyote/1.1" is Tomcat's HTTP connector; the "1.1" is the connector protocol
#   version, NOT the Tomcat version — so canonicalize to tomcat and drop that version
#   (an unknown version is then correctly suppressed by correlation, instead of
#   dumping every historical CVE for a mis-versioned product).
_SERVER_ALIASES = {
    "apache-coyote": ("tomcat", True),
}


def _norm(name: str) -> str:
    return re.sub(r"\.min$", "", (name or "").strip().lower())


def _ecosystem(name: str):
    return "npm" if _norm(name) in _NPM_LIBS else None


def _add(out, name, version, evidence):
    name = _norm(name)
    if not name:
        return
    alias = _SERVER_ALIASES.get(name)
    if alias:
        name = alias[0]
        if alias[1]:            # drop the misleading embedded version
            version = None
    key = (name, version or "")
    if key in out:
        return
    out[key] = {"name": name, "version": version, "ecosystem": _ecosystem(name),
                "evidence": evidence}


def _from_headers(out, headers):
    srv = headers.get("server")
    if srv:
        m = re.match(r"([A-Za-z][A-Za-z0-9_\-]+)[/ ]" + _VER, srv)
        if m:
            _add(out, m.group(1), m.group(2), f"Server: {srv[:80]}")
        else:
            _add(out, srv.split("/")[0].split()[0], None, f"Server: {srv[:80]}")
    xpb = headers.get("x-powered-by")
    if xpb:
        m = re.match(r"([A-Za-z][A-Za-z0-9_.\-]+)(?:[/ ]" + _VER + ")?", xpb)
        if m:
            _add(out, m.group(1), m.group(2), f"X-Powered-By: {xpb[:80]}")
    xasp = headers.get("x-aspnet-version")
    if xasp:
        _add(out, "asp.net", xasp.strip(), f"X-AspNet-Version: {xasp[:40]}")
    gen = headers.get("x-generator")
    if gen:
        m = re.match(r"([A-Za-z][A-Za-z0-9_.\-]+)(?:[/ ]" + _VER + ")?", gen)
        if m:
            _add(out, m.group(1), m.group(2), f"X-Generator: {gen[:80]}")


def _from_cookies(out, set_cookies):
    for c in set_cookies:
        cname = (c.split("=", 1)[0] or "").strip().lower()
        if cname in _COOKIE_HINTS:
            fw, ver = _COOKIE_HINTS[cname]
            _add(out, fw, ver, f"cookie: {cname}")


def _from_html(out, body):
    # <meta name="generator" content="WordPress 6.3">
    for m in re.finditer(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']',
                         body, re.I):
        g = m.group(1)
        vm = re.search(_VER, g)
        _add(out, re.split(r"[ /]", g)[0], vm.group(1) if vm else None, f"meta generator: {g[:60]}")
    # Angular runtime marker: <app-root ng-version="17.0.2">
    for m in re.finditer(r'ng-version=["\']' + _VER + r'["\']', body, re.I):
        _add(out, "angular", m.group(1), "ng-version attribute")
    # Versioned script/link filenames: jquery-1.12.0.min.js, bootstrap@4.3.1/...
    for m in re.finditer(r'(?:src|href)=["\']([^"\']+\.(?:js|css))["\']', body, re.I):
        base = urlparse(m.group(1)).path.rsplit("/", 1)[-1]
        vm = re.search(r"([A-Za-z][A-Za-z0-9_\-]*?)[-.@]v?" + _VER, base)
        if vm:
            _add(out, vm.group(1), vm.group(2), f"asset: {base[:60]}")


# Library banner patterns inside JS bundles (best-effort, non-minified builds).
_JS_BANNERS = [
    (r"jQuery(?: JavaScript Library)? v" + _VER, "jquery"),
    (r"Bootstrap v" + _VER, "bootstrap"),
    (r"AngularJS v" + _VER, "angularjs"),
    (r"lodash[^\n]*?(?:Version|v)" + _VER, "lodash"),
    (r"moment\.js[^\n]*?version " + _VER, "moment"),
    (r"Vue\.js v" + _VER, "vue"),
]


def _scan_js(out, text, src):
    chunk = text[:200000]
    for pat, name in _JS_BANNERS:
        m = re.search(pat, chunk, re.I)
        if m:
            _add(out, name, m.group(1), f"bundle banner in {src[:50]}")


def fingerprint_tech(url: str, *, headers=None, timeout: int = 15, pacer=None,
                     max_bundles: int = 2) -> list:
    """Return the detected component inventory for `url`. Non-destructive GETs only."""
    out: dict = {}
    if pacer is not None:
        pacer.wait()
    ev, r = capture_http(url, headers=headers, timeout=timeout)
    if r is None:
        return []
    _from_headers(out, {k.lower(): v for k, v in r.headers.items()})
    sc = r.headers.get_list("set-cookie") if hasattr(r.headers, "get_list") \
        else ([r.headers.get("set-cookie")] if r.headers.get("set-cookie") else [])
    _from_cookies(out, [c for c in sc if c])
    body = r.text or ""
    _from_html(out, body)

    # Bounded, same-origin JS bundle banner scan.
    base = urlparse(url)
    scripts = re.findall(r'<script[^>]+src=["\']([^"\']+\.js[^"\']*)["\']', body, re.I)
    scanned = 0
    for s in scripts:
        if scanned >= max_bundles:
            break
        full = urljoin(url, s)
        if urlparse(full).netloc != base.netloc:
            continue  # same-origin only
        if pacer is not None:
            pacer.wait()
        _, rj = capture_http(full, headers=headers, timeout=timeout)
        if rj is not None and rj.text:
            _scan_js(out, rj.text, s)
            scanned += 1
    return list(out.values())

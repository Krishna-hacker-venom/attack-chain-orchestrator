"""
app/services/cve_lookup.py

Live CVE lookup against REAL, authoritative sources — the anti-hallucination
foundation for the correlation engine. The LLM never invents CVE IDs; it may only
reference records returned here, each traceable to NVD or OSV.

Sources:
  * OSV.dev  — version-aware, best for package ecosystems (npm JS libs, etc.)
  * NVD      — keyword search, best for servers/frameworks (Apache, nginx, …)

PRIVACY: only generic technology tokens (e.g. "jquery", "express") ever leave this
process. The target host/URL and any engagement identity are NEVER sent. The
User-Agent is a generic client name, never the user's identity.

Egress-optional: on any network error, or when disabled via settings, every function
returns [] so the correlation engine still forms hypotheses — just without CVE refs.
"""

import json
import threading
import time
import urllib.parse
import urllib.request
from typing import Optional

_NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_OSV = "https://api.osv.dev/v1/query"
_UA = "attack-chain-orchestrator-cve-lookup"  # generic; carries no user/target identity

_cache: dict = {}
_lock = threading.Lock()
_last_nvd = [0.0]
_NVD_MIN_INTERVAL = 6.5  # NVD allows ~5 req/30s without an API key — stay gentle


def _enabled() -> bool:
    try:
        from app.core.config import settings
        return getattr(settings, "cve_lookup_enabled", True)
    except Exception:
        return True


def _http_json(url: str, data: Optional[dict] = None, timeout: int = 20):
    headers = {"User-Agent": _UA, "Accept": "application/json"}
    if data is not None:
        body = json.dumps(data).encode()
        headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    else:
        req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (fixed hosts)
        return json.loads(r.read().decode("utf-8", "replace"))


def _nvd_cvss(cve: dict):
    m = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = m.get(key)
        if arr:
            d = arr[0]
            data = d.get("cvssData", {})
            return data.get("baseScore"), (data.get("baseSeverity") or d.get("baseSeverity"))
    return None, None


def query_nvd(product: str, version: Optional[str] = None, limit: int = 5) -> list:
    """Keyword-search NVD for a product. version (if given) is used only to rank/flag
    relevance in the summary — NVD keyword search is not strictly version-filtered."""
    if not _enabled() or not product:
        return []
    with _lock:
        wait = _NVD_MIN_INTERVAL - (time.monotonic() - _last_nvd[0])
        if wait > 0:
            time.sleep(wait)
        _last_nvd[0] = time.monotonic()
    url = f"{_NVD}?keywordSearch={urllib.parse.quote(product)}&resultsPerPage={int(limit)}"
    try:
        d = _http_json(url)
    except Exception:
        return []
    out = []
    for item in d.get("vulnerabilities", [])[:limit]:
        cve = item.get("cve", {})
        cid = cve.get("id")
        if not cid:
            continue
        descs = cve.get("descriptions", [])
        summary = next((x.get("value", "") for x in descs if x.get("lang") == "en"),
                       descs[0].get("value", "") if descs else "")
        score, sev = _nvd_cvss(cve)
        out.append({
            "id": cid, "source": "nvd", "summary": summary[:300],
            "cvss": score, "severity": sev,
            "version_relevant": bool(version and version in summary),
            "url": f"https://nvd.nist.gov/vuln/detail/{cid}",
        })
    return out


def query_osv(name: str, version: Optional[str] = None, ecosystem: str = "npm",
              limit: int = 5) -> list:
    """Query OSV.dev for a package (optionally pinned to a version). Prefers the CVE
    alias as the id so references are real CVEs, not just GHSA ids."""
    if not _enabled() or not name:
        return []
    payload = {"package": {"name": name, "ecosystem": ecosystem}}
    if version:
        payload["version"] = version
    try:
        d = _http_json(_OSV, data=payload)
    except Exception:
        return []
    out = []
    for v in d.get("vulns", [])[:limit]:
        aliases = v.get("aliases", []) or []
        cid = next((a for a in aliases if a.startswith("CVE-")), v.get("id"))
        summary = v.get("summary") or (v.get("details") or "")
        sev_label = (v.get("database_specific") or {}).get("severity")
        out.append({
            "id": cid, "source": "osv", "summary": summary[:300],
            "cvss": None, "severity": sev_label,
            "version_relevant": bool(version),
            "url": f"https://osv.dev/vulnerability/{v.get('id')}",
        })
    return out


def lookup(product: str, version: Optional[str] = None,
           ecosystem: Optional[str] = None, limit: int = 5) -> list:
    """Unified entry. With an ecosystem (e.g. 'npm' for a JS lib) → OSV (version-aware);
    otherwise → NVD keyword search. Cached by (product, version, ecosystem)."""
    key = (product or "").lower(), (version or ""), (ecosystem or "")
    with _lock:
        if key in _cache:
            return _cache[key]
    records = (query_osv(product, version, ecosystem, limit) if ecosystem
               else query_nvd(product, version, limit))
    with _lock:
        _cache[key] = records
    return records


def valid_cve_ids(records: list) -> set:
    """The set of ids actually returned by a real source — used as the hard
    anti-hallucination guard: any CVE the LLM cites that isn't in here is dropped."""
    return {r.get("id") for r in (records or []) if r.get("id")}

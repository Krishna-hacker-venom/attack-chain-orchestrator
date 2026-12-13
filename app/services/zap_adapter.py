"""
ZAP Adapter — OWASP ZAP (daemon mode) ke REST API ko wrap karta hai.

Flow:
1. Spider scan  -> target ke endpoints discover karta hai
2. Active scan  -> discovered endpoints par vulnerabilities test karta hai
3. Alerts fetch -> raw findings nikalta hai, humare schema mein convert karta hai
"""

import os
import time
import requests
from typing import List, Dict, Any
from urllib.parse import urlparse
from dotenv import load_dotenv

load_dotenv()


def _norm_authority(url: str) -> str:
    """PURE: scheme-aware host:port for comparing a URL against ZAP's Sites tree.
    Default ports are resolved (http->80, https->443) so 'http://h' and 'http://h:80'
    compare equal. Returns '' if no host can be parsed."""
    p = urlparse(url if "://" in url else "http://" + url)
    host = (p.hostname or "").lower()
    if not host:
        return ""
    port = p.port or (443 if p.scheme == "https" else 80)
    return f"{host}:{port}"


def host_in_zap_sites(sites: List[str], target_url: str) -> bool:
    """PURE: True iff ZAP's Sites tree (core/view/sites) contains the target's host:port.
    ZAP only lists a site here once it has PERSISTED at least one HTTP message for it, so
    this is the authoritative 'did ZAP actually record the target' check — unlike the
    spider's crawl-queue count, which reports seed URLs even when persistence failed."""
    want = _norm_authority(target_url)
    if not want:
        return False
    return any(_norm_authority(s) == want for s in sites)


class ZapAdapter:
    def __init__(self):
        self.base_url = os.getenv("ZAP_BASE_URL", "http://localhost:8090")
        # Agar future mein api key enable karo to .env mein ZAP_API_KEY daal dena
        self.api_key = os.getenv("ZAP_API_KEY", "")

    def _get(self, endpoint: str, params: Dict[str, Any] = None,
             timeout: int = 30) -> Dict[str, Any]:
        """Internal helper: ZAP ke JSON API ko GET request bhejta hai.
        `timeout` is per-call — status polls are quick (30s), but fetching a big scan's
        alerts needs much longer, so get_alerts() passes a larger value."""
        params = params or {}
        if self.api_key:
            params["apikey"] = self.api_key

        url = f"{self.base_url}/JSON/{endpoint}/"
        resp = requests.get(url, params=params, timeout=timeout)
        resp.raise_for_status()
        return resp.json()

    def start_spider(self, target_url: str) -> str:
        """Target par spider (crawler) shuru karta hai. Returns scan_id."""
        result = self._get("spider/action/scan", {"url": target_url})
        return result["scan"]

    def wait_for_spider(self, scan_id: str, poll_interval: int = 2, timeout: int = 600) -> int:
        """Spider complete hone tak poll karta hai (100% tak). Returns URLs found count."""
        elapsed = 0
        while elapsed < timeout:
            status = self._get("spider/view/status", {"scanId": scan_id})
            if int(status["status"]) >= 100:
                results = self._get("spider/view/results", {"scanId": scan_id})
                urls_found = len(results.get("results", []))
                if urls_found == 0:
                    raise RuntimeError(
                        f"Spider ne target par 0 URLs discover kiye. "
                        f"Ho sakta hai target unreachable ho EC2 se, ya URL scheme (http/https) galat ho, "
                        f"ya DNS resolve na ho raha ho. Pehle target_url ko manually curl karke verify karo."
                    )
                return urls_found
            time.sleep(poll_interval)
            elapsed += poll_interval
        raise TimeoutError(f"Spider scan {scan_id} {timeout}s mein complete nahi hua.")

    def start_active_scan(self, target_url: str) -> str:
        """Target par active scan (vulnerability testing) shuru karta hai. Returns scan_id."""
        result = self._get("ascan/action/scan", {"url": target_url, "recurse": "true"})
        return result["scan"]

    def wait_for_active_scan(self, scan_id: str, poll_interval: int = 5, timeout: int = 1200) -> None:
        """Active scan complete hone tak poll karta hai, progress print karte hue."""
        elapsed = 0
        last_percent = -1
        while elapsed < timeout:
            status = self._get("ascan/view/status", {"scanId": scan_id})
            percent = int(status["status"])
            if percent != last_percent:
                print(f"  Active scan progress: {percent}%  (elapsed: {elapsed}s)")
                last_percent = percent
            if percent >= 100:
                return
            time.sleep(poll_interval)
            elapsed += poll_interval
        raise TimeoutError(f"Active scan {scan_id} {timeout}s mein complete nahi hua.")

    def get_alerts(self, target_url: str, page: int = 500,
                   timeout: int = 180, retries: int = 3) -> List[Dict[str, Any]]:
        """Fetch ZAP's raw alerts (findings) for the target, PAGED so a big scan's result
        set never times out in one giant response (the bug that discarded completed scans).
        Retries transient read-timeouts because ZAP is still busy right after a scan."""
        alerts: List[Dict[str, Any]] = []
        start = 0
        while True:
            last_err = None
            for attempt in range(retries):
                try:
                    result = self._get("core/view/alerts",
                                       {"baseurl": target_url, "start": start, "count": page},
                                       timeout=timeout)
                    break
                except (requests.exceptions.ReadTimeout,
                        requests.exceptions.ConnectionError) as e:
                    last_err = e
                    time.sleep(2 * (attempt + 1))  # brief backoff; ZAP may still be loading
            else:
                raise TimeoutError(
                    f"ZAP core/view/alerts {retries}x timed out after the scan completed "
                    f"(start={start}). Alerts are too large/slow to fetch: {last_err}")
            batch = result.get("alerts", [])
            alerts.extend(batch)
            if len(batch) < page:   # last page
                break
            start += page
        return alerts

    def _normalize(self, raw_alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        findings = []
        for alert in raw_alerts:
            findings.append({
                "name": alert.get("name"),
                "risk": alert.get("risk"),          # High / Medium / Low / Informational
                "confidence": alert.get("confidence"),
                "url": alert.get("url"),
                "param": alert.get("param"),
                "description": alert.get("description"),
                "solution": alert.get("solution"),
                "cweid": alert.get("cweid"),
                "wascid": alert.get("wascid"),
                "evidence": alert.get("evidence"),
            })
        return findings

    def run_scan(self, target_url: str, on_progress=None, active: bool = True,
                 spider_timeout: int = 600, ascan_timeout: int = 3600,
                 poll_interval: int = 3) -> List[Dict[str, Any]]:
        """Full scan with LIVE progress. `on_progress(phase, percent, extra)` is called
        as the spider and active scan advance (phase: 'spider' | 'active_scan' |
        'analyzing'; percent 0-100). `active=False` runs the spider + ZAP passive scan
        ONLY (no intrusive active scan) — the 'passive' scan type. Returns findings."""
        def report(phase, pct, **extra):
            if on_progress:
                try:
                    on_progress(phase, int(pct), extra)
                except Exception:
                    pass

        # --- Spider (always; gives ZAP traffic to passively analyse) ---
        report("spider", 0)
        spider_id = self.start_spider(target_url)
        elapsed = 0; last = -1
        while elapsed < spider_timeout:
            pct = int(self._get("spider/view/status", {"scanId": spider_id})["status"])
            if pct != last:
                report("spider", pct); last = pct
            if pct >= 100:
                break
            time.sleep(poll_interval); elapsed += poll_interval
        else:
            raise TimeoutError(f"Spider {spider_id} {spider_timeout}s mein complete nahi hua.")
        urls_found = len(self._get("spider/view/results", {"scanId": spider_id}).get("results", []))
        if urls_found == 0:
            raise RuntimeError(
                "Spider ne 0 URLs discover kiye — target unreachable (EC2 se), galat "
                "http/https scheme, ya DNS resolve na hona ho sakta hai. Pehle curl karke verify karo.")

        # Authoritative reachability check: the spider's crawl-queue count (urls_found)
        # includes seed URLs even when ZAP FAILED TO PERSIST them, so it can read >0 while
        # ZAP actually recorded nothing. A URL only appears in core/view/sites once ZAP has
        # persisted a message for it — so if the host is absent here, active scan would 400
        # with URL_NOT_FOUND and any passive alerts would be empty. Fail loudly with the real
        # cause instead. (Seen in the wild: ZAP's HSQLDB session DB grows huge / corrupts after
        # a long-running daemon -> "IO error: RowInputBinary ... EOFException" in zap.log ->
        # every persist fails -> restart ZAP with a fresh session.)
        sites = self._get("core/view/sites").get("sites", [])
        if not host_in_zap_sites(sites, target_url):
            raise RuntimeError(
                f"ZAP spider ran but recorded 0 persisted messages for {target_url} "
                f"(host absent from ZAP's Sites tree, though the crawl queue listed "
                f"{urls_found} seed URL(s)). ZAP could not reach OR could not persist the "
                f"target. Most common cause: a corrupt/oversized ZAP session database — check "
                f"~/.ZAP/zap.log for 'IO error: RowInputBinary' / 'EOFException' and the size "
                f"of ~/.ZAP/session/*.data, then restart ZAP with a FRESH session and retry. "
                f"(Recon reaching the target does NOT prove ZAP can persist it.)")
        report("spider", 100, urls=urls_found)

        # --- Active scan (only for active/full scan types) ---
        if active:
            report("active_scan", 0)
            ascan_id = self.start_active_scan(target_url)
            elapsed = 0; last = -1
            while elapsed < ascan_timeout:
                pct = int(self._get("ascan/view/status", {"scanId": ascan_id})["status"])
                if pct != last:
                    report("active_scan", pct); last = pct
                if pct >= 100:
                    break
                time.sleep(poll_interval); elapsed += poll_interval
            else:
                raise TimeoutError(f"Active scan {ascan_id} {ascan_timeout}s mein complete nahi hua.")
            report("active_scan", 100)

        report("analyzing", 100)
        return self._normalize(self.get_alerts(target_url))

    def run_full_scan(self, target_url: str) -> List[Dict[str, Any]]:
        """Back-compat wrapper: spider + active scan, no progress callback."""
        return self.run_scan(target_url, active=True)


if __name__ == "__main__":
    # Quick manual test
    adapter = ZapAdapter()
    target = "http://localhost:3000"  # OWASP Juice Shop (apna authorized target yahan daalo)
    print(f"Scanning {target} ...")
    findings = adapter.run_full_scan(target)
    print(f"Total findings: {len(findings)}")
    for f in findings[:5]:
        print(f"- [{f['risk']}] {f['name']} @ {f['url']}")
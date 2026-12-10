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
from dotenv import load_dotenv

load_dotenv()


class ZapAdapter:
    def __init__(self):
        self.base_url = os.getenv("ZAP_BASE_URL", "http://localhost:8090")
        # Agar future mein api key enable karo to .env mein ZAP_API_KEY daal dena
        self.api_key = os.getenv("ZAP_API_KEY", "")

    def _get(self, endpoint: str, params: Dict[str, Any] = None) -> Dict[str, Any]:
        """Internal helper: ZAP ke JSON API ko GET request bhejta hai."""
        params = params or {}
        if self.api_key:
            params["apikey"] = self.api_key

        url = f"{self.base_url}/JSON/{endpoint}/"
        resp = requests.get(url, params=params, timeout=30)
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

    def get_alerts(self, target_url: str) -> List[Dict[str, Any]]:
        """Target ke liye ZAP ke raw alerts (findings) nikalta hai."""
        result = self._get("core/view/alerts", {"baseurl": target_url})
        return result.get("alerts", [])

    def run_full_scan(self, target_url: str) -> List[Dict[str, Any]]:
        spider_id = self.start_spider(target_url)
        urls_found = self.wait_for_spider(spider_id)
        print(f"Spider ne {urls_found} URLs discover kiye.")

        ascan_id = self.start_active_scan(target_url)
        self.wait_for_active_scan(ascan_id, timeout=3600)   # 1200 -> 3600 (1 hour)

        raw_alerts = self.get_alerts(target_url)
        ...


        # Normalize: sirf wahi fields rakho jo aage chain planner ko chahiye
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


if __name__ == "__main__":
    # Quick manual test
    adapter = ZapAdapter()
    target = "http://localhost:3000"  # OWASP Juice Shop (apna authorized target yahan daalo)
    print(f"Scanning {target} ...")
    findings = adapter.run_full_scan(target)
    print(f"Total findings: {len(findings)}")
    for f in findings[:5]:
        print(f"- [{f['risk']}] {f['name']} @ {f['url']}")